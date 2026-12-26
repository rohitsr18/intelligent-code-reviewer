"""Tests for Branch 72: GitHub, Google (Gmail), and Apple OAuth 2.0 / OIDC social auth."""

import base64
import json
import time
from typing import Any, Dict

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pydantic import SecretStr

from app.admin import oauth
from app.admin.oauth import (
    OAUTH_BIND_COOKIE,
    OAuthError,
    OAuthIdentity,
    build_authorization_url,
    build_redirect_uri,
    get_oauth_flow_store,
    mint_apple_client_secret,
    verify_apple_id_token,
    verify_google_id_token,
)
from app.admin.user_auth import (
    USER_SESSION_COOKIE,
    CustomerRegisterRequest,
    get_customer_auth_store,
)
from app.core.config import Settings
from app.core.rate_limiter import rate_limiter
from app.main import app
from services.public_site.main import create_app as create_public_site_app


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_int(val: int) -> str:
    length = (val.bit_length() + 7) // 8
    return _b64u(val.to_bytes(length, "big"))


def _make_apple_rsa_fixture():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "apple-test-kid",
                "use": "sig",
                "alg": "RS256",
                "n": _b64u_int(pub_nums.n),
                "e": _b64u_int(pub_nums.e),
            }
        ]
    }

    def sign(claims: Dict[str, Any], *, kid: str = "apple-test-kid", alg: str = "RS256") -> str:
        hdr = _b64u(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode("utf-8"))
        body = _b64u(json.dumps(claims).encode("utf-8"))
        msg = f"{hdr}.{body}".encode("ascii")
        sig = priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())
        return f"{hdr}.{body}.{_b64u(sig)}"

    return jwks, sign


def _configured_settings(**overrides: Any) -> Settings:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    pem = ec_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    base: Dict[str, Any] = {
        "_env_file": None,
        "environment": "test",
        "oauth_public_base_url": "http://127.0.0.1:8080",
        "github_oauth_client_id": "gh-client-id",
        "github_oauth_client_secret": SecretStr("gh-client-secret"),
        "google_oauth_client_id": "google-client-id.apps.googleusercontent.com",
        "google_oauth_client_secret": SecretStr("google-client-secret"),
        "apple_oauth_client_id": "com.codesarathi.web",
        "apple_oauth_team_id": "TEAM123456",
        "apple_oauth_key_id": "KEY1234567",
        "apple_oauth_private_key": SecretStr(pem),
    }
    base.update(overrides)
    return Settings(**base)


def test_apple_es256_secret_and_rs256_id_token_verification():
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    pem = ec_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    cfg = _configured_settings(apple_oauth_private_key=SecretStr(pem))
    client_secret = mint_apple_client_secret(cfg)
    p0, p1, p2 = client_secret.split(".")
    hdr = json.loads(oauth._b64url_decode(p0))
    claims = json.loads(oauth._b64url_decode(p1))
    raw_sig = oauth._b64url_decode(p2)
    assert hdr["alg"] == "ES256" and hdr["kid"] == "KEY1234567"
    assert claims["aud"] == "https://appleid.apple.com"
    assert claims["iss"] == "TEAM123456" and claims["sub"] == "com.codesarathi.web"
    assert len(raw_sig) == 64
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    ec_priv.public_key().verify(
        encode_dss_signature(r, s), f"{p0}.{p1}".encode("ascii"), ec.ECDSA(hashes.SHA256())
    )

    jwks, sign = _make_apple_rsa_fixture()
    now = int(time.time())
    good_claims = {
        "iss": "https://appleid.apple.com",
        "aud": "com.codesarathi.web",
        "sub": "001234.abcdef.5678",
        "email": "dev@privaterelay.appleid.com",
        "email_verified": "true",
        "nonce": "nonce-ok",
        "iat": now,
        "exp": now + 300,
    }
    ident = verify_apple_id_token(
        sign(good_claims),
        client_id="com.codesarathi.web",
        expected_nonce="nonce-ok",
        jwks=jwks,
        apple_user_json=json.dumps({"name": {"firstName": "Aarav", "lastName": "Mehta"}}),
        now_epoch=now,
    )
    assert ident.provider == "apple"
    assert ident.email == "dev@privaterelay.appleid.com"
    assert ident.email_verified is True
    assert ident.display_name == "Aarav Mehta"

    # Reject wrong nonce, wrong aud, wrong iss, expired, unverified email, unknown kid
    for bad_claims, bad_kid, expect_code in [
        (dict(good_claims, nonce="wrong"), "apple-test-kid", "invalid_state"),
        (dict(good_claims, aud="other-app"), "apple-test-kid", "oauth_failed"),
        (dict(good_claims, iss="https://evil.example"), "apple-test-kid", "oauth_failed"),
        (dict(good_claims, exp=now - 120), "apple-test-kid", "oauth_failed"),
        (dict(good_claims, email_verified="false"), "apple-test-kid", "email_unverified"),
        (good_claims, "unknown-kid", "oauth_failed"),
    ]:
        with pytest.raises(OAuthError) as exc:
            verify_apple_id_token(
                sign(bad_claims, kid=bad_kid),
                client_id="com.codesarathi.web",
                expected_nonce="nonce-ok",
                jwks=jwks,
                now_epoch=now,
            )
        assert exc.value.error_code == expect_code


def test_google_id_token_verification_and_prod_https_guard(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("ENABLE_MOCK_AUTH", raising=False)

    def fake_verify(token, _req, audience):
        assert audience == "g-client"
        if token == "good":
            return {
                "iss": "https://accounts.google.com",
                "sub": "10998877",
                "email": "user@gmail.com",
                "email_verified": True,
                "nonce": "n-123",
                "name": "Priya Nair",
            }
        if token == "unverified":
            return {
                "iss": "https://accounts.google.com",
                "sub": "10998877",
                "email": "user@gmail.com",
                "email_verified": False,
                "nonce": "n-123",
            }
        return {
            "iss": "https://evil.example",
            "sub": "1",
            "email": "x@gmail.com",
            "email_verified": True,
            "nonce": "n-123",
        }

    monkeypatch.setattr(oauth.google_id_token, "verify_oauth2_token", fake_verify)
    ident = verify_google_id_token("good", client_id="g-client", expected_nonce="n-123")
    assert ident.email == "user@gmail.com" and ident.display_name == "Priya Nair"

    with pytest.raises(OAuthError) as e_nonce:
        verify_google_id_token("good", client_id="g-client", expected_nonce="wrong")
    assert e_nonce.value.error_code == "invalid_state"

    with pytest.raises(OAuthError) as e_unv:
        verify_google_id_token("unverified", client_id="g-client", expected_nonce="n-123")
    assert e_unv.value.error_code == "email_unverified"

    with pytest.raises(OAuthError) as e_iss:
        verify_google_id_token("bad-iss", client_id="g-client", expected_nonce="n-123")
    assert e_iss.value.error_code == "oauth_failed"

    cfg = _configured_settings()
    gh_url = build_authorization_url(
        "github", state="s", code_challenge="c", nonce="n", settings=cfg
    )
    gg_url = build_authorization_url(
        "google", state="s", code_challenge="c", nonce="n", settings=cfg
    )
    ap_url = build_authorization_url(
        "apple", state="s", code_challenge="c", nonce="n", settings=cfg
    )
    assert gh_url.startswith("https://github.com/login/oauth/authorize?")
    assert "code_challenge_method=S256" in gh_url
    assert gg_url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert "nonce=n" in gg_url
    assert ap_url.startswith("https://appleid.apple.com/auth/authorize?")
    assert "response_mode=form_post" in ap_url

    prod_bad = Settings(
        _env_file=None,
        environment="production",
        iap_enabled=True,
        iap_audience="/projects/1/global/backendServices/2",
        enable_mock_auth=False,
        analytics_pseudonym_key="pepper",
        github_oauth_client_id="gh-id",
        oauth_public_base_url="http://insecure.example.com",
    )
    with pytest.raises(RuntimeError, match="OAUTH_PUBLIC_BASE_URL"):
        prod_bad.validate_production_security()
    with pytest.raises(OAuthError):
        build_redirect_uri("github", prod_bad)


@pytest.mark.asyncio
async def test_oauth_unconfigured_fail_closed_and_strict_login_requires_existing_account(
    monkeypatch,
):
    get_customer_auth_store().reset_all()
    get_oauth_flow_store().reset_all()
    rate_limiter.reset()

    # 1) Unconfigured providers fail closed
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8080"
    ) as client:
        r_prov = await client.get("/api/v1/public/auth/providers")
        assert r_prov.status_code == 200
        assert all(p["configured"] is False for p in r_prov.json()["providers"])

        r_start_unconf = await client.get(
            "/api/v1/public/auth/oauth/github/start?mode=login", follow_redirects=False
        )
        assert r_start_unconf.status_code == 303
        assert "auth_error=provider_not_configured" in r_start_unconf.headers["location"]
        assert (
            await client.get("/api/v1/public/auth/oauth/unknown/start?mode=login")
        ).status_code == 404

    # 2) Configure providers + fake code exchange verifying login vs signup strictly
    cfg = _configured_settings()
    import app.api.v1.public_site as public_site_mod

    current_identity: Dict[str, OAuthIdentity] = {}

    async def fake_exchange(
        provider: str,
        *,
        code: str,
        code_verifier: str,
        expected_nonce: str,
        settings=None,
        apple_user_json=None,
    ) -> OAuthIdentity:
        assert code and code_verifier and expected_nonce
        return current_identity[provider]

    monkeypatch.setattr(public_site_mod, "get_settings", lambda: cfg)
    monkeypatch.setattr(oauth, "get_settings", lambda: cfg)
    monkeypatch.setattr(public_site_mod, "exchange_code_for_identity", fake_exchange)

    from urllib.parse import parse_qs, urlparse

    async def run_flow(
        client: httpx.AsyncClient, provider: str, mode: str, *, post_cb: bool = False
    ):
        r_s = await client.get(
            f"/api/v1/public/auth/oauth/{provider}/start?mode={mode}", follow_redirects=False
        )
        assert r_s.status_code == 302
        qs = parse_qs(urlparse(r_s.headers["location"]).query)
        state = qs["state"][0]
        if post_cb:
            return await client.post(
                "/api/v1/public/auth/oauth/apple/callback",
                data={"code": "code-123", "state": state, "user": "{}"},
                follow_redirects=False,
            )
        return await client.get(
            f"/api/v1/public/auth/oauth/{provider}/callback?code=code-123&state={state}",
            follow_redirects=False,
        )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8080"
        ) as client:
            # Providers now report configured=True
            r_p = await client.get("/api/v1/public/auth/providers")
            assert all(p["configured"] is True for p in r_p.json()["providers"])

            # Sign in with GitHub/Google/Apple when NO account exists -> REJECTED!
            for prov, subj, mail, is_post in [
                ("github", "gh-101", "ghost@example.com", False),
                ("google", "gg-202", "ghost@gmail.com", False),
                ("apple", "ap-303", "ghost@privaterelay.appleid.com", True),
            ]:
                current_identity[prov] = OAuthIdentity(
                    provider=prov,
                    subject=subj,
                    email=mail,
                    email_verified=True,
                    display_name="Ghost User",
                )
                r_cb = await run_flow(client, prov, "login", post_cb=is_post)
                assert r_cb.status_code == 303
                assert "auth_error=account_not_found" in r_cb.headers["location"]
                assert f"provider={prov}" in r_cb.headers["location"]
                assert USER_SESSION_COOKIE not in r_cb.cookies

            # Unverified email rejected even on signup
            current_identity["github"] = OAuthIdentity(
                provider="github",
                subject="gh-unv",
                email="unv@example.com",
                email_verified=False,
                display_name="Unverified",
            )
            r_unv = await run_flow(client, "github", "signup")
            assert "auth_error=email_unverified" in r_unv.headers["location"]

            # Sign UP with GitHub -> creates account & sets session cookie
            current_identity["github"] = OAuthIdentity(
                provider="github",
                subject="gh-101",
                email="dev@example.com",
                email_verified=True,
                display_name="Dev GitHub",
            )
            r_up = await run_flow(client, "github", "signup")
            assert r_up.status_code == 303
            assert "auth_ok=github" in r_up.headers["location"]
            r_me = await client.get("/api/v1/public/auth/me")
            assert r_me.status_code == 200
            assert r_me.json()["user"]["email"] == "dev@example.com"
            assert r_me.json()["user"]["auth_providers"] == ["github"]

            # Password login against OAuth-only account MUST fail uniformly (401)
            r_pw = await client.post(
                "/api/v1/public/auth/login",
                json={"identifier": "dev@example.com", "password": "Some!Password123"},
            )
            assert r_pw.status_code == 401

            # Duplicate signup with same GitHub provider -> rejected (account_exists)
            r_dup_p = await run_flow(client, "github", "signup")
            assert "auth_error=account_exists" in r_dup_p.headers["location"]

            # Duplicate signup with different provider but same email -> rejected (email_exists)
            rate_limiter.reset()
            current_identity["google"] = OAuthIdentity(
                provider="google",
                subject="gg-same-mail",
                email="dev@example.com",
                email_verified=True,
                display_name="Dev Gmail",
            )
            r_dup_e = await run_flow(client, "google", "signup")
            assert "auth_error=email_exists" in r_dup_e.headers["location"]

            # Sign IN with GitHub NOW succeeds because account exists!
            await client.post("/api/v1/public/auth/logout")
            r_in = await run_flow(client, "github", "login")
            assert "auth_ok=github" in r_in.headers["location"]

            # Sign IN with Apple when account exists (created via Apple signup)
            current_identity["apple"] = OAuthIdentity(
                provider="apple",
                subject="ap-303",
                email="apple-user@privaterelay.appleid.com",
                email_verified=True,
                display_name="Apple Dev",
            )
            r_ap_up = await run_flow(client, "apple", "signup", post_cb=True)
            assert "auth_ok=apple" in r_ap_up.headers["location"]
            r_ap_in = await run_flow(client, "apple", "login", post_cb=True)
            assert "auth_ok=apple" in r_ap_in.headers["location"]

            # GET callback on apple fails closed
            r_ap_get = await client.get(
                "/api/v1/public/auth/oauth/apple/callback?code=x&state=y", follow_redirects=False
            )
            assert "auth_error=oauth_failed" in r_ap_get.headers["location"]

            # Existing email/password account links Google safely on verified-email sign-in
            rate_limiter.reset()
            store = get_customer_auth_store()
            store.register(
                CustomerRegisterRequest(
                    display_name="Pw User",
                    email="pw-user@gmail.com",
                    password="Strong!Password123",
                    accepted_terms=True,
                )
            )
            current_identity["google"] = OAuthIdentity(
                provider="google",
                subject="gg-pw-1",
                email="pw-user@gmail.com",
                email_verified=True,
                display_name="Pw User",
            )
            r_link = await run_flow(client, "google", "login")
            assert "auth_ok=google" in r_link.headers["location"]
            r_me2 = await client.get("/api/v1/public/auth/me")
            assert sorted(r_me2.json()["user"]["auth_providers"]) == ["google", "password"]

            # Different Google subject trying to claim same email -> rejected (provider_linked_other)
            current_identity["google"] = OAuthIdentity(
                provider="google",
                subject="gg-impostor",
                email="pw-user@gmail.com",
                email_verified=True,
                display_name="Impostor",
            )
            r_imp = await run_flow(client, "google", "login")
            assert "auth_error=provider_linked_other" in r_imp.headers["location"]

            # Replayed state & mismatched bind cookie & provider denial
            rate_limiter.reset()
            r_s = await client.get(
                "/api/v1/public/auth/oauth/github/start?mode=login", follow_redirects=False
            )
            state_once = parse_qs(urlparse(r_s.headers["location"]).query)["state"][0]
            # Provider swap rejected
            r_swap = await client.get(
                f"/api/v1/public/auth/oauth/google/callback?code=c&state={state_once}",
                follow_redirects=False,
            )
            assert "auth_error=invalid_state" in r_swap.headers["location"]
            # Second use (replay) rejected
            r_replay = await client.get(
                f"/api/v1/public/auth/oauth/github/callback?code=c&state={state_once}",
                follow_redirects=False,
            )
            assert "auth_error=invalid_state" in r_replay.headers["location"]

            # Missing bind cookie rejected
            r_s2 = await client.get(
                "/api/v1/public/auth/oauth/github/start?mode=login", follow_redirects=False
            )
            state2 = parse_qs(urlparse(r_s2.headers["location"]).query)["state"][0]
            client.cookies.delete(OAUTH_BIND_COOKIE, path="/api/v1/public/auth/oauth")
            r_nobind = await client.get(
                f"/api/v1/public/auth/oauth/github/callback?code=c&state={state2}",
                follow_redirects=False,
            )
            assert "auth_error=invalid_state" in r_nobind.headers["location"]

            # Provider access_denied error handled cleanly
            r_s3 = await client.get(
                "/api/v1/public/auth/oauth/github/start?mode=login", follow_redirects=False
            )
            state3 = parse_qs(urlparse(r_s3.headers["location"]).query)["state"][0]
            r_den = await client.get(
                f"/api/v1/public/auth/oauth/github/callback?error=access_denied&state={state3}",
                follow_redirects=False,
            )
            assert "auth_error=oauth_denied" in r_den.headers["location"]

        # Microservice parity check on services/public_site
        site_app = create_public_site_app()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=site_app), base_url="http://127.0.0.1:8080"
        ) as sc:
            r_mp = await sc.get("/api/v1/public/auth/providers")
            assert r_mp.status_code == 200
            assert len(r_mp.json()["providers"]) == 3
    finally:
        get_customer_auth_store().reset_all()
        get_oauth_flow_store().reset_all()
        rate_limiter.reset()


@pytest.mark.asyncio
async def test_exchange_code_for_identity_all_providers_and_edge_cases(monkeypatch):
    cfg = _configured_settings()
    jwks, sign_apple = _make_apple_rsa_fixture()
    now = int(time.time())
    apple_tok_good = sign_apple(
        {
            "iss": "https://appleid.apple.com",
            "aud": "com.codesarathi.web",
            "sub": "apple-sub-1",
            "email": "a@privaterelay.appleid.com",
            "email_verified": True,
            "nonce": "nonce-ap",
            "iat": now,
            "exp": now + 300,
        }
    )
    apple_tok_unknown = sign_apple(
        {
            "iss": "https://appleid.apple.com",
            "aud": "com.codesarathi.web",
            "sub": "apple-sub-1",
            "email": "a@privaterelay.appleid.com",
            "email_verified": True,
            "nonce": "nonce-ap",
            "iat": now,
            "exp": now + 300,
        },
        kid="rotated-kid",
    )
    state_flags = {"gh_verified": True, "jwks_calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://github.com/login/oauth/access_token":
            return httpx.Response(200, json={"access_token": "gho-test"})
        if url == "https://api.github.com/user":
            return httpx.Response(200, json={"id": 42, "name": "Octo Dev", "login": "octo"})
        if url == "https://api.github.com/user/emails":
            return httpx.Response(
                200,
                json=[
                    {
                        "email": "octo@example.com",
                        "primary": True,
                        "verified": state_flags["gh_verified"],
                    }
                ],
            )
        if url == "https://oauth2.googleapis.com/token":
            return httpx.Response(200, json={"id_token": "fake-google-id"})
        if url == "https://appleid.apple.com/auth/token":
            return httpx.Response(200, json={"id_token": apple_tok_good})
        if url == "https://appleid.apple.com/auth/keys":
            state_flags["jwks_calls"] += 1
            return httpx.Response(200, json=jwks)
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient
    mock_transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        oauth.httpx,
        "AsyncClient",
        lambda *a, **kw: real_async_client(*a, transport=mock_transport, **kw),
    )
    monkeypatch.setattr(
        oauth.google_id_token,
        "verify_oauth2_token",
        lambda tok, _req, audience: {
            "iss": "https://accounts.google.com",
            "sub": "g-42",
            "email": "octo@gmail.com",
            "email_verified": True,
            "nonce": "nonce-gg",
            "name": "Octo Gmail",
        },
    )

    # GitHub verified primary email succeeds
    gh = await oauth.exchange_code_for_identity(
        "github", code="c1", code_verifier="v1", expected_nonce="n1", settings=cfg
    )
    assert gh.subject == "42" and gh.email == "octo@example.com" and gh.display_name == "Octo Dev"

    # GitHub unverified primary email rejected
    state_flags["gh_verified"] = False
    with pytest.raises(OAuthError) as exc_gh:
        await oauth.exchange_code_for_identity(
            "github", code="c1", code_verifier="v1", expected_nonce="n1", settings=cfg
        )
    assert exc_gh.value.error_code == "email_unverified"

    # Google exchange succeeds
    gg = await oauth.exchange_code_for_identity(
        "google", code="c2", code_verifier="v2", expected_nonce="nonce-gg", settings=cfg
    )
    assert gg.subject == "g-42" and gg.email == "octo@gmail.com"

    # Apple exchange fetches JWKS, verifies RS256 ID token, parses user name
    oauth._apple_jwks_cache = (0.0, {})
    ap = await oauth.exchange_code_for_identity(
        "apple",
        code="c3",
        code_verifier="v3",
        expected_nonce="nonce-ap",
        settings=cfg,
        apple_user_json=json.dumps({"name": {"firstName": "Asha", "lastName": "Rao"}}),
    )
    assert ap.subject == "apple-sub-1" and ap.display_name == "Asha Rao"

    # Apple unknown kid triggers a JWKS refresh and still fails closed when absent
    def handler_unknown(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://appleid.apple.com/auth/token":
            return httpx.Response(200, json={"id_token": apple_tok_unknown})
        if str(request.url) == "https://appleid.apple.com/auth/keys":
            state_flags["jwks_calls"] += 1
            return httpx.Response(200, json=jwks)
        return httpx.Response(404)

    monkeypatch.setattr(
        oauth.httpx,
        "AsyncClient",
        lambda *a, **kw: real_async_client(
            *a, transport=httpx.MockTransport(handler_unknown), **kw
        ),
    )
    calls_before = state_flags["jwks_calls"]
    with pytest.raises(OAuthError):
        await oauth.exchange_code_for_identity(
            "apple", code="c4", code_verifier="v4", expected_nonce="nonce-ap", settings=cfg
        )
    assert state_flags["jwks_calls"] == calls_before + 1

    # Invalid code / unconfigured provider / missing secret fail closed
    with pytest.raises(OAuthError):
        await oauth.exchange_code_for_identity(
            "github", code="", code_verifier="v", expected_nonce="n", settings=cfg
        )
    with pytest.raises(OAuthError):
        await oauth.exchange_code_for_identity(
            "github",
            code="c",
            code_verifier="v",
            expected_nonce="n",
            settings=Settings(_env_file=None, environment="test"),
        )
    with pytest.raises(OAuthError):
        mint_apple_client_secret(Settings(_env_file=None, environment="test"))
    assert oauth._parse_apple_user_name("not-json") is None
    assert oauth._parse_apple_user_name(json.dumps({"name": "bad"})) is None
    assert oauth._clean_display_name("4111 1111 1111 1111", "a@b.com") == "Code Sarathi User"
    assert oauth._clean_display_name("", "dev@example.com") == "dev"


@pytest.mark.asyncio
async def test_oauth_fail_closed_error_paths(monkeypatch):
    cfg = _configured_settings()
    with pytest.raises(OAuthError):
        build_authorization_url("unknown", state="s", code_challenge="c", nonce="n", settings=cfg)
    with pytest.raises(OAuthError):
        oauth.OAuthFlowStore().create(provider="unknown", mode="login")
    with pytest.raises(OAuthError):
        oauth.OAuthFlowStore().create(provider="github", mode="invalid")
    with pytest.raises(OAuthError):
        oauth.OAuthFlowStore().consume(provider="github", state="", bind_cookie="b")
    with pytest.raises(OAuthError):
        mint_apple_client_secret(
            _configured_settings(apple_oauth_private_key=SecretStr("not-a-valid-pem"))
        )
    rsa_pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        .decode("utf-8")
    )
    with pytest.raises(OAuthError):
        mint_apple_client_secret(_configured_settings(apple_oauth_private_key=SecretStr(rsa_pem)))
    with pytest.raises(OAuthError):
        verify_apple_id_token("bad", client_id="c", expected_nonce="n", jwks={"keys": []})
    with pytest.raises(OAuthError):
        verify_apple_id_token("a.b.c", client_id="c", expected_nonce="n", jwks={"keys": []})
    with pytest.raises(OAuthError):
        oauth._rsa_public_key_from_jwk({"kty": "EC"})
    with pytest.raises(OAuthError):
        build_redirect_uri(
            "github", _configured_settings(oauth_public_base_url="ftp://invalid.example")
        )

    real_async_client = httpx.AsyncClient

    def err_handler(request: httpx.Request) -> httpx.Response:
        if "github.com/login/oauth/access_token" in str(request.url):
            return httpx.Response(500)
        if "oauth2.googleapis.com/token" in str(request.url):
            return httpx.Response(200, json={})
        if "appleid.apple.com/auth/token" in str(request.url):
            return httpx.Response(401)
        if "appleid.apple.com/auth/keys" in str(request.url):
            return httpx.Response(502)
        return httpx.Response(500)

    monkeypatch.setattr(
        oauth.httpx,
        "AsyncClient",
        lambda *a, **kw: real_async_client(*a, transport=httpx.MockTransport(err_handler), **kw),
    )
    for prov in ("github", "google", "apple"):
        with pytest.raises(OAuthError):
            await oauth.exchange_code_for_identity(
                prov, code="c", code_verifier="v", expected_nonce="n", settings=cfg
            )
    with pytest.raises(OAuthError):
        await oauth._fetch_apple_jwks(force_refresh=True)
    with pytest.raises(OAuthError):
        await oauth.exchange_code_for_identity(
            "unknown", code="c", code_verifier="v", expected_nonce="n", settings=cfg
        )
