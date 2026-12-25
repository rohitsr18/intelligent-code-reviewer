import base64
import json
import time
from typing import Optional
from unittest.mock import MagicMock

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import HTTPException

from app.auth import iap
from app.auth.iap import (
    IAP_ISSUER,
    get_current_user,
    get_iap_public_keys,
    reset_jwk_cache,
    resolve_role,
    verify_iap_token,
)
from app.auth.models import AuthenticatedUser, Role
from app.auth.rbac import require_role
from app.core import config


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_jwt(header: dict, payload: dict, private_key, alg: str = "ES256") -> str:
    h = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h}.{p}".encode("ascii")
    if alg == "ES256":
        der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == "RS256":
        sig = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        sig = b"none"
    return f"{h}.{p}.{_b64u(sig)}"


@pytest.fixture
def test_ec_key():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    numbers = public_key.public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "kid": "test-key-id-1",
        "alg": "ES256",
        "x": _b64u(numbers.x.to_bytes(32, "big")),
        "y": _b64u(numbers.y.to_bytes(32, "big")),
    }
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return {
        "kid": "test-key-id-1",
        "private_key": private_key,
        "public_pem": pem_public,
        "jwk": jwk,
    }


@pytest.fixture
def test_rsa_key():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    numbers = public_key.public_numbers()
    n_bytes = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e_bytes = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    jwk = {
        "kty": "RSA",
        "kid": "test-rsa-1",
        "alg": "RS256",
        "n": _b64u(n_bytes),
        "e": _b64u(e_bytes),
    }
    return {"kid": "test-rsa-1", "private_key": private_key, "jwk": jwk}


def make_token(
    key_info: dict,
    email: str = "alice@company.com",
    sub: str = "accounts.google.com:12345",
    aud: str = "/projects/123/global/backendServices/456",
    exp_offset: int = 3600,
    nbf_offset: int = -10,
    iat_offset: int = -5,
    issuer: str = IAP_ISSUER,
    alg: str = "ES256",
    extra_claims: Optional[dict] = None,
) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "aud": aud,
        "sub": sub,
        "email": email,
        "hd": "company.com",
        "iat": now + iat_offset,
        "nbf": now + nbf_offset,
        "exp": now + exp_offset,
    }
    if extra_claims:
        payload.update(extra_claims)
    headers = {"kid": key_info["kid"], "alg": alg}
    return _sign_jwt(headers, payload, key_info["private_key"], alg=alg)


@pytest.mark.asyncio
async def test_valid_iap_token_verification_pem_and_jwk(test_ec_key, test_rsa_key):
    aud = "/projects/123/global/backendServices/456"
    token_ec = make_token(test_ec_key, aud=aud)
    claims_pem = await verify_iap_token(
        token_ec, expected_audience=aud, public_keys={test_ec_key["kid"]: test_ec_key["public_pem"]}
    )
    assert claims_pem["email"] == "alice@company.com"

    claims_jwk = await verify_iap_token(
        token_ec, expected_audience=aud, public_keys={"keys": [test_ec_key["jwk"]]}
    )
    assert claims_jwk["sub"] == "accounts.google.com:12345"

    token_rsa = make_token(test_rsa_key, aud=aud, alg="RS256")
    claims_rsa = await verify_iap_token(
        token_rsa, expected_audience=aud, public_keys={"keys": [test_rsa_key["jwk"]]}
    )
    assert claims_rsa["email"] == "alice@company.com"


@pytest.mark.asyncio
async def test_expired_nbf_future_iat_and_bad_issuer_rejected(test_ec_key):
    aud = "/projects/123/global/backendServices/456"
    keys = {"keys": [test_ec_key["jwk"]]}

    for kwargs in (
        {"exp_offset": -120},
        {"nbf_offset": 300},
        {"iat_offset": 300},
        {"issuer": "https://evil.example"},
    ):
        token = make_token(test_ec_key, aud=aud, **kwargs)
        with pytest.raises(HTTPException) as exc_info:
            await verify_iap_token(token, expected_audience=aud, public_keys=keys)
        assert exc_info.value.status_code == 401
        assert exc_info.value.detail == "Invalid IAP token assertion"


@pytest.mark.asyncio
async def test_alg_none_and_tampered_signature_rejected(test_ec_key):
    aud = "/projects/123/global/backendServices/456"
    keys = {"keys": [test_ec_key["jwk"]]}

    alg_none_token = make_token(test_ec_key, aud=aud, alg="none")
    with pytest.raises(HTTPException) as exc:
        await verify_iap_token(alg_none_token, expected_audience=aud, public_keys=keys)
    assert exc.value.status_code == 401

    valid = make_token(test_ec_key, aud=aud)
    parts = valid.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    with pytest.raises(HTTPException) as exc:
        await verify_iap_token(tampered, expected_audience=aud, public_keys=keys)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_wrong_and_empty_audience_rejected(test_ec_key):
    keys = {test_ec_key["kid"]: test_ec_key["public_pem"]}
    token = make_token(test_ec_key, aud="/projects/999/global/backendServices/999")

    for expected in ("/projects/123/global/backendServices/456", ""):
        with pytest.raises(HTTPException) as exc_info:
            await verify_iap_token(token, expected_audience=expected, public_keys=keys)
        assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_unknown_key_id_and_malformed_token_rejected(test_ec_key):
    token = make_token(test_ec_key)
    with pytest.raises(HTTPException) as exc_info:
        await verify_iap_token(token, public_keys={"other-key": test_ec_key["public_pem"]})
    assert exc_info.value.status_code == 401

    with pytest.raises(HTTPException) as exc_info:
        await verify_iap_token("not.a.valid-json-jwt", public_keys={"other-key": ""})
    assert exc_info.value.status_code == 401

    with pytest.raises(HTTPException) as exc_info:
        await verify_iap_token("two.segments", public_keys={"other-key": ""})
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_key_rotation_triggers_refresh(monkeypatch, test_ec_key):
    reset_jwk_cache()
    aud = "/projects/123/global/backendServices/456"
    call_count = {"n": 0}

    async def mock_fetch(client=None, force_refresh=False):
        call_count["n"] += 1
        if not force_refresh:
            return {"keys": [{"kid": "old-key"}]}
        return {"keys": [test_ec_key["jwk"]]}

    monkeypatch.setattr(iap, "get_iap_public_keys", mock_fetch)
    token = make_token(test_ec_key, aud=aud)
    claims = await verify_iap_token(token, expected_audience=aud)
    assert claims["email"] == "alice@company.com"
    assert call_count["n"] == 2


def test_resolve_role_ignores_untrusted_jwt_role_claim(monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "reviewer_emails", ["lead@company.com"])
    assert resolve_role("admin@company.com", {}) == Role.ADMIN
    assert resolve_role("lead@company.com", {}) == Role.REVIEWER
    # Untrusted claim outside mock dev mode must NOT escalate privileges
    assert resolve_role("attacker@company.com", {"role": "admin"}) == Role.ENGINEER
    assert resolve_role("attacker@company.com", {"role": "reviewer"}) == Role.ENGINEER
    # Untrusted claim outside explicit mock-header path (even dev_mode=True) must NOT escalate
    assert resolve_role("dev@company.com", {"dev_mode": True, "role": "reviewer"}) == Role.ENGINEER
    # Explicit is_mock=True honored only in test/dev with enable_mock_auth=True
    assert (
        resolve_role("dev@company.com", {"dev_mode": True, "role": "reviewer"}, is_mock=True)
        == Role.REVIEWER
    )


@pytest.mark.asyncio
async def test_rbac_require_role():
    admin_user = AuthenticatedUser(user_id="1", email="a@c.com", role=Role.ADMIN)
    reviewer_user = AuthenticatedUser(user_id="2", email="b@c.com", role=Role.REVIEWER)
    engineer_user = AuthenticatedUser(user_id="3", email="c@c.com", role=Role.ENGINEER)

    check_admin = require_role(Role.ADMIN)
    assert await check_admin(admin_user) == admin_user
    with pytest.raises(HTTPException) as exc:
        await check_admin(engineer_user)
    assert exc.value.status_code == 403

    check_reviewer = require_role(Role.REVIEWER)
    assert await check_reviewer(reviewer_user) == reviewer_user
    assert await check_reviewer(admin_user) == admin_user
    with pytest.raises(HTTPException) as exc:
        await check_reviewer(engineer_user)
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_mock_auth_blocked_when_disabled(monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "iap_enabled", False)
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "enable_mock_auth", False)

    request = MagicMock()
    request.headers = {}
    user = await get_current_user(
        request,
        x_mock_user_email="admin@company.com",
        x_mock_user_role="admin",
    )
    assert user.role == Role.ENGINEER
    assert user.email == "developer@company.local"


@pytest.mark.asyncio
async def test_invalid_iap_token_does_not_fallback_to_mock_in_dev(monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "iap_enabled", False)
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "enable_mock_auth", True)

    request = MagicMock()
    request.headers = {}
    with pytest.raises(HTTPException) as exc:
        await get_current_user(
            request,
            x_goog_iap_jwt_assertion="invalid.token.here",
            x_mock_user_email="admin@company.com",
        )
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_prod_mode_rejects_mock_headers_and_enforces_domain(monkeypatch, test_ec_key):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "iap_enabled", True)
    monkeypatch.setattr(settings, "iap_audience", "test-aud")
    monkeypatch.setattr(settings, "allowed_hosted_domains", ["company.com"])

    async def mock_keys(force_refresh=False):
        return {"keys": [test_ec_key["jwk"]]}

    monkeypatch.setattr(iap, "get_iap_public_keys", mock_keys)
    request = MagicMock()
    request.headers = {}

    # Missing assertion header -> 401 even if mock admin header supplied
    with pytest.raises(HTTPException) as exc:
        await get_current_user(
            request,
            x_goog_iap_jwt_assertion=None,
            x_mock_user_email="admin@company.com",
            x_mock_user_role="admin",
        )
    assert exc.value.status_code == 401

    # Disallowed hosted domain -> 403
    bad_hd = make_token(test_ec_key, aud="test-aud", extra_claims={"hd": "evil.com"})
    with pytest.raises(HTTPException) as exc:
        await get_current_user(request, x_goog_iap_jwt_assertion=bad_hd)
    assert exc.value.status_code == 403

    # Valid domain & claim 'role: admin' MUST NOT escalate
    good_token = make_token(
        test_ec_key,
        aud="test-aud",
        email="staff.eng@company.com",
        extra_claims={"role": "admin"},
    )
    user = await get_current_user(request, x_goog_iap_jwt_assertion=good_token)
    assert user.email == "staff.eng@company.com"
    assert user.role == Role.ENGINEER
    assert user.hosted_domain == "company.com"

    # Missing email claim -> 401
    no_email = make_token(test_ec_key, aud="test-aud", extra_claims={"email": ""})
    with pytest.raises(HTTPException) as exc:
        await get_current_user(request, x_goog_iap_jwt_assertion=no_email)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_prod_mode_missing_audience_returns_503(monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "iap_enabled", True)
    monkeypatch.setattr(settings, "iap_audience", "")
    request = MagicMock()
    request.headers = {}
    with pytest.raises(HTTPException) as exc:
        await get_current_user(request, x_goog_iap_jwt_assertion="a.b.c")
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_get_iap_public_keys_mocked_and_failure():
    reset_jwk_cache()

    async def ok_handler(request: httpx.Request):
        return httpx.Response(200, json={"keys": [{"kid": "k1", "alg": "ES256"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as client:
        keys = await get_iap_public_keys(client=client)
        assert keys["keys"][0]["kid"] == "k1"

    # Subsequent failure returns stale cached keys safely
    async def fail_handler(request: httpx.Request):
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(fail_handler)) as client:
        stale = await get_iap_public_keys(client=client, force_refresh=True)
        assert stale["keys"][0]["kid"] == "k1"

    # Cold failure raises 503
    reset_jwk_cache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(fail_handler)) as client:
        with pytest.raises(HTTPException) as exc:
            await get_iap_public_keys(client=client)
        assert exc.value.status_code == 503
