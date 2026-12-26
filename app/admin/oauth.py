"""Hardened OAuth 2.0 / OIDC social authentication for GitHub, Google (Gmail), and Apple.

Security guarantees:
- RFC 7636 PKCE (`S256`), single-use CSPRNG `state`, OIDC `nonce`, and browser-binding cookie.
- `mode` (`login` vs `signup`) is bound server-side inside the state store so callbacks cannot be
  downgraded/escalated to auto-create accounts during sign-in.
- Verified email is mandatory for every provider (GitHub queries `/user/emails` for primary+verified;
  Google verifies RS256 ID token via `google.oauth2.id_token`; Apple verifies RS256 ID token against
  cached Apple JWKS and signs `client_secret` JWTs with ES256).
- Strict HTTPS allowlisted provider origins with `follow_redirects=False` and 8s timeout (no SSRF).
- Fail-closed when provider credentials are missing; zero hardcoded keys or fake auth bypasses.
"""

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token

from app.admin.models import _reject_raw_pan
from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

OAUTH_PROVIDERS = ("github", "google", "apple")
OAUTH_BIND_COOKIE = "cs_oauth_bind"
OAUTH_FLOW_TTL_SECONDS = 600
_MAX_PENDING_FLOWS = 5000
_HTTP_TIMEOUT_SECONDS = 8.0
_JWKS_CACHE_TTL_SECONDS = 3600
_JWT_LEEWAY_SECONDS = 60

PROVIDER_LABELS: Dict[str, str] = {
    "github": "GitHub",
    "google": "Google / Gmail",
    "apple": "Apple",
}

_GITHUB_AUTH_URL = "https://github.com/login/oauth/authorize"
_GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
_GITHUB_USER_URL = "https://api.github.com/user"
_GITHUB_EMAILS_URL = "https://api.github.com/user/emails"

_GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")

_APPLE_AUTH_URL = "https://appleid.apple.com/auth/authorize"
_APPLE_TOKEN_URL = "https://appleid.apple.com/auth/token"
_APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys"
_APPLE_ISSUER = "https://appleid.apple.com"

_SAFE_SUBJECT_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")


class OAuthError(Exception):
    def __init__(self, status_code: int, error_code: str, message: str) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class OAuthIdentity:
    provider: str
    subject: str
    email: str
    email_verified: bool
    display_name: str


@dataclass(frozen=True)
class OAuthPendingFlow:
    provider: str
    mode: str  # "login" | "signup"
    pkce_verifier: str
    nonce: str
    bind_hash: str
    expires_at_mono: float


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def pkce_pair() -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _clean_display_name(raw: Optional[str], fallback_email: str) -> str:
    candidate = (raw or "").strip()
    if not candidate:
        candidate = fallback_email.split("@", 1)[0]
    candidate = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", candidate).strip()[:80]
    if not candidate:
        candidate = "Code Sarathi User"
    try:
        cleaned = _reject_raw_pan(candidate)
    except ValueError:
        return "Code Sarathi User"
    return cleaned or "Code Sarathi User"


def _secret_value(secret: Any) -> str:
    if secret is None:
        return ""
    return str(secret.get_secret_value() or "").strip()


def is_provider_configured(provider: str, settings: Optional[Settings] = None) -> bool:
    cfg = settings or get_settings()
    if provider == "github":
        return bool(cfg.github_oauth_client_id and _secret_value(cfg.github_oauth_client_secret))
    if provider == "google":
        return bool(cfg.google_oauth_client_id and _secret_value(cfg.google_oauth_client_secret))
    if provider == "apple":
        return bool(
            cfg.apple_oauth_client_id
            and cfg.apple_oauth_team_id
            and cfg.apple_oauth_key_id
            and _secret_value(cfg.apple_oauth_private_key)
        )
    return False


def list_provider_status(settings: Optional[Settings] = None) -> List[Dict[str, Any]]:
    cfg = settings or get_settings()
    return [
        {
            "id": pid,
            "label": PROVIDER_LABELS[pid],
            "configured": is_provider_configured(pid, cfg),
        }
        for pid in OAUTH_PROVIDERS
    ]


def build_redirect_uri(provider: str, settings: Optional[Settings] = None) -> str:
    cfg = settings or get_settings()
    base = (cfg.oauth_public_base_url or "http://127.0.0.1:8080").rstrip("/")
    if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", base):
        raise OAuthError(
            500, "provider_not_configured", "Invalid OAUTH_PUBLIC_BASE_URL configuration."
        )
    if cfg.is_production and not base.startswith("https://"):
        raise OAuthError(
            500, "provider_not_configured", "OAUTH_PUBLIC_BASE_URL must use https:// in production."
        )
    return f"{base}/api/v1/public/auth/oauth/{provider}/callback"


def build_authorization_url(
    provider: str,
    *,
    state: str,
    code_challenge: str,
    nonce: str,
    settings: Optional[Settings] = None,
) -> str:
    cfg = settings or get_settings()
    if provider not in OAUTH_PROVIDERS or not is_provider_configured(provider, cfg):
        raise OAuthError(
            503,
            "provider_not_configured",
            f"{PROVIDER_LABELS.get(provider, provider)} sign-in is not configured on this server.",
        )
    redirect_uri = build_redirect_uri(provider, cfg)
    if provider == "github":
        params = {
            "client_id": cfg.github_oauth_client_id,
            "redirect_uri": redirect_uri,
            "scope": "read:user user:email",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{_GITHUB_AUTH_URL}?{urlencode(params)}"
    if provider == "google":
        params = {
            "client_id": cfg.google_oauth_client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{_GOOGLE_AUTH_URL}?{urlencode(params)}"
    params = {
        "client_id": cfg.apple_oauth_client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "response_mode": "form_post",
        "scope": "name email",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{_APPLE_AUTH_URL}?{urlencode(params)}"


class OAuthFlowStore:
    """Bounded thread-safe store for single-use OAuth state/PKCE/nonce records."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._flows: Dict[str, OAuthPendingFlow] = {}

    def _prune_unlocked(self, now_mono: float) -> None:
        if len(self._flows) >= _MAX_PENDING_FLOWS:
            expired = [k for k, v in self._flows.items() if v.expires_at_mono <= now_mono]
            for k in expired:
                self._flows.pop(k, None)
            while len(self._flows) >= _MAX_PENDING_FLOWS:
                self._flows.pop(next(iter(self._flows)), None)

    def create(self, *, provider: str, mode: str) -> Tuple[str, str, str, str]:
        if provider not in OAUTH_PROVIDERS:
            raise OAuthError(400, "oauth_failed", "Unsupported OAuth provider.")
        if mode not in ("login", "signup"):
            raise OAuthError(400, "oauth_failed", "Auth mode must be 'login' or 'signup'.")
        state = secrets.token_urlsafe(32)
        bind_token = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(24)
        verifier, challenge = pkce_pair()
        now_mono = time.monotonic()
        with self._lock:
            self._prune_unlocked(now_mono)
            self._flows[_sha256_hex(state)] = OAuthPendingFlow(
                provider=provider,
                mode=mode,
                pkce_verifier=verifier,
                nonce=nonce,
                bind_hash=_sha256_hex(bind_token),
                expires_at_mono=now_mono + OAUTH_FLOW_TTL_SECONDS,
            )
        return state, bind_token, challenge, nonce

    def consume(
        self,
        *,
        provider: str,
        state: str,
        bind_cookie: Optional[str],
        require_bind_cookie: bool = True,
    ) -> OAuthPendingFlow:
        if not state or len(state) > 256:
            raise OAuthError(400, "invalid_state", "Missing or invalid OAuth state.")
        state_key = _sha256_hex(state)
        now_mono = time.monotonic()
        with self._lock:
            flow = self._flows.pop(state_key, None)
        if flow is None or flow.expires_at_mono <= now_mono or flow.provider != provider:
            raise OAuthError(
                400, "invalid_state", "Sign-in session expired or mismatched. Please retry."
            )
        if require_bind_cookie:
            if not bind_cookie or not hmac.compare_digest(_sha256_hex(bind_cookie), flow.bind_hash):
                raise OAuthError(
                    400,
                    "invalid_state",
                    "Browser binding check failed. Start sign-in again from this tab.",
                )
        elif bind_cookie and not hmac.compare_digest(_sha256_hex(bind_cookie), flow.bind_hash):
            raise OAuthError(
                400, "invalid_state", "Browser binding mismatch. Please retry sign-in."
            )
        return flow

    def reset_all(self) -> None:
        with self._lock:
            self._flows.clear()


_flow_store: Optional[OAuthFlowStore] = None
_flow_lock = threading.Lock()


def get_oauth_flow_store() -> OAuthFlowStore:
    global _flow_store
    if _flow_store is None:
        with _flow_lock:
            if _flow_store is None:
                _flow_store = OAuthFlowStore()
    return _flow_store


def mint_apple_client_secret(settings: Optional[Settings] = None) -> str:
    cfg = settings or get_settings()
    raw_pem = _secret_value(cfg.apple_oauth_private_key)
    if not (cfg.apple_oauth_team_id and cfg.apple_oauth_key_id and cfg.apple_oauth_client_id):
        raise OAuthError(
            503, "provider_not_configured", "Apple Sign In credentials are incomplete."
        )
    if not raw_pem:
        raise OAuthError(503, "provider_not_configured", "Apple private key is not configured.")
    pem_bytes = raw_pem.replace("\\n", "\n").encode("utf-8")
    try:
        key = serialization.load_pem_private_key(pem_bytes, password=None)
    except Exception as exc:
        raise OAuthError(500, "oauth_failed", "Invalid Apple signing key configuration.") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise OAuthError(500, "oauth_failed", "Apple signing key must be EC P-256 (ES256).")

    now = int(time.time())
    header = {"alg": "ES256", "kid": cfg.apple_oauth_key_id, "typ": "JWT"}
    payload = {
        "iss": cfg.apple_oauth_team_id,
        "iat": now,
        "exp": now + 300,
        "aud": _APPLE_ISSUER,
        "sub": cfg.apple_oauth_client_id,
    }
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    der_sig = key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{_b64url_encode(raw_sig)}"


def _parse_apple_user_name(user_json: Optional[str]) -> Optional[str]:
    if not user_json or len(user_json) > 1024:
        return None
    try:
        data = json.loads(user_json)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    name_obj = data.get("name")
    if not isinstance(name_obj, dict):
        return None
    first = str(name_obj.get("firstName") or "").strip()[:40]
    last = str(name_obj.get("lastName") or "").strip()[:40]
    combined = " ".join(part for part in (first, last) if part)
    return combined or None


def _rsa_public_key_from_jwk(jwk: Dict[str, Any]) -> rsa.RSAPublicKey:
    if jwk.get("kty") != "RSA" or not jwk.get("n") or not jwk.get("e"):
        raise OAuthError(401, "oauth_failed", "Invalid Apple JWK key material.")
    n = int.from_bytes(_b64url_decode(str(jwk["n"])), "big")
    e = int.from_bytes(_b64url_decode(str(jwk["e"])), "big")
    return rsa.RSAPublicNumbers(e=e, n=n).public_key()


def verify_apple_id_token(
    id_token: str,
    *,
    client_id: str,
    expected_nonce: str,
    jwks: Dict[str, Any],
    apple_user_json: Optional[str] = None,
    now_epoch: Optional[int] = None,
) -> OAuthIdentity:
    parts = (id_token or "").split(".")
    if len(parts) != 3:
        raise OAuthError(401, "oauth_failed", "Malformed Apple ID token.")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except Exception as exc:
        raise OAuthError(401, "oauth_failed", "Could not decode Apple ID token.") from exc

    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise OAuthError(401, "oauth_failed", "Malformed Apple ID token payload.")
    if header.get("alg") != "RS256" or not header.get("kid"):
        raise OAuthError(401, "oauth_failed", "Unsupported Apple ID token algorithm.")

    kid = str(header["kid"])
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    jwk = next(
        (k for k in (keys or []) if isinstance(k, dict) and str(k.get("kid")) == kid),
        None,
    )
    if jwk is None:
        raise OAuthError(401, "oauth_failed", "Unknown Apple signing key ID.")

    pub = _rsa_public_key_from_jwk(jwk)
    signing_bytes = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        pub.verify(signature, signing_bytes, padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:
        raise OAuthError(401, "oauth_failed", "Apple ID token signature invalid.") from exc

    now = int(time.time()) if now_epoch is None else now_epoch
    if claims.get("iss") != _APPLE_ISSUER:
        raise OAuthError(401, "oauth_failed", "Apple ID token issuer mismatch.")
    aud = claims.get("aud")
    if aud != client_id and not (isinstance(aud, list) and client_id in aud):
        raise OAuthError(401, "oauth_failed", "Apple ID token audience mismatch.")
    exp = int(claims.get("exp") or 0)
    iat = int(claims.get("iat") or 0)
    if exp + _JWT_LEEWAY_SECONDS <= now or iat - _JWT_LEEWAY_SECONDS > now:
        raise OAuthError(401, "oauth_failed", "Apple ID token expired or not yet valid.")

    tok_nonce = str(claims.get("nonce") or "")
    if not tok_nonce or not hmac.compare_digest(tok_nonce, expected_nonce):
        raise OAuthError(401, "invalid_state", "Apple ID token nonce mismatch.")

    sub = str(claims.get("sub") or "").strip()
    email = str(claims.get("email") or "").strip().lower()
    raw_verified = claims.get("email_verified")
    email_verified = raw_verified is True or str(raw_verified).lower() == "true"
    if not sub or not _SAFE_SUBJECT_RE.fullmatch(sub):
        raise OAuthError(401, "oauth_failed", "Invalid Apple subject identifier.")
    if not email or not email_verified:
        raise OAuthError(403, "email_unverified", "A verified Apple email address is required.")
    display_name = _clean_display_name(_parse_apple_user_name(apple_user_json), email)
    return OAuthIdentity(
        provider="apple",
        subject=sub,
        email=email,
        email_verified=True,
        display_name=display_name,
    )


def verify_google_id_token(
    id_token: str,
    *,
    client_id: str,
    expected_nonce: str,
) -> OAuthIdentity:
    try:
        claims = google_id_token.verify_oauth2_token(
            id_token, google_requests.Request(), audience=client_id
        )
    except Exception as exc:
        raise OAuthError(401, "oauth_failed", "Google ID token verification failed.") from exc

    if claims.get("iss") not in _GOOGLE_ISSUERS:
        raise OAuthError(401, "oauth_failed", "Google ID token issuer mismatch.")
    tok_nonce = str(claims.get("nonce") or "")
    if not tok_nonce or not hmac.compare_digest(tok_nonce, expected_nonce):
        raise OAuthError(401, "invalid_state", "Google ID token nonce mismatch.")
    sub = str(claims.get("sub") or "").strip()
    email = str(claims.get("email") or "").strip().lower()
    email_verified = claims.get("email_verified") is True
    if not sub or not _SAFE_SUBJECT_RE.fullmatch(sub):
        raise OAuthError(401, "oauth_failed", "Invalid Google subject identifier.")
    if not email or not email_verified:
        raise OAuthError(403, "email_unverified", "A verified Google email address is required.")
    display_name = _clean_display_name(str(claims.get("name") or ""), email)
    return OAuthIdentity(
        provider="google",
        subject=sub,
        email=email,
        email_verified=True,
        display_name=display_name,
    )


_jwks_lock = threading.Lock()
_apple_jwks_cache: Tuple[float, Dict[str, Any]] = (0.0, {})


async def _fetch_apple_jwks(*, force_refresh: bool = False) -> Dict[str, Any]:
    global _apple_jwks_cache
    now_mono = time.monotonic()
    with _jwks_lock:
        exp_mono, cached = _apple_jwks_cache
        if not force_refresh and cached and exp_mono > now_mono:
            return cached
    async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS, follow_redirects=False) as client:
        resp = await client.get(_APPLE_JWKS_URL)
        if resp.status_code != 200:
            raise OAuthError(502, "oauth_failed", "Unable to fetch Apple signing keys.")
        data = resp.json()
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise OAuthError(502, "oauth_failed", "Invalid Apple JWKS response.")
    with _jwks_lock:
        _apple_jwks_cache = (time.monotonic() + _JWKS_CACHE_TTL_SECONDS, data)
    return data


async def exchange_code_for_identity(
    provider: str,
    *,
    code: str,
    code_verifier: str,
    expected_nonce: str,
    settings: Optional[Settings] = None,
    apple_user_json: Optional[str] = None,
) -> OAuthIdentity:
    cfg = settings or get_settings()
    if not code or len(code) > 2048:
        raise OAuthError(400, "oauth_failed", "Missing or invalid authorization code.")
    if not is_provider_configured(provider, cfg):
        raise OAuthError(
            503,
            "provider_not_configured",
            f"{PROVIDER_LABELS.get(provider, provider)} sign-in is not configured on this server.",
        )
    redirect_uri = build_redirect_uri(provider, cfg)

    async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS, follow_redirects=False) as client:
        if provider == "github":
            tok_resp = await client.post(
                _GITHUB_TOKEN_URL,
                headers={"Accept": "application/json"},
                data={
                    "client_id": cfg.github_oauth_client_id,
                    "client_secret": _secret_value(cfg.github_oauth_client_secret),
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": code_verifier,
                },
            )
            if tok_resp.status_code != 200:
                raise OAuthError(401, "oauth_failed", "GitHub token exchange failed.")
            access_token = str(tok_resp.json().get("access_token") or "")
            if not access_token:
                raise OAuthError(401, "oauth_failed", "GitHub did not return an access token.")
            auth_hdr = {
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github+json",
            }
            user_resp = await client.get(_GITHUB_USER_URL, headers=auth_hdr)
            emails_resp = await client.get(_GITHUB_EMAILS_URL, headers=auth_hdr)
            if user_resp.status_code != 200 or emails_resp.status_code != 200:
                raise OAuthError(401, "oauth_failed", "Unable to read GitHub account profile.")
            u_data = user_resp.json()
            e_list = emails_resp.json()
            raw_id = u_data.get("id")
            if raw_id is None or not _SAFE_SUBJECT_RE.fullmatch(str(raw_id)):
                raise OAuthError(401, "oauth_failed", "Invalid GitHub user ID.")
            primary_verified = next(
                (
                    str(e.get("email") or "").strip().lower()
                    for e in (e_list if isinstance(e_list, list) else [])
                    if isinstance(e, dict)
                    and e.get("primary") is True
                    and e.get("verified") is True
                ),
                "",
            )
            if not primary_verified:
                raise OAuthError(
                    403,
                    "email_unverified",
                    "A verified primary email address is required on your GitHub account.",
                )
            display_name = _clean_display_name(
                str(u_data.get("name") or u_data.get("login") or ""), primary_verified
            )
            return OAuthIdentity(
                provider="github",
                subject=str(raw_id),
                email=primary_verified,
                email_verified=True,
                display_name=display_name,
            )

        if provider == "google":
            tok_resp = await client.post(
                _GOOGLE_TOKEN_URL,
                data={
                    "grant_type": "authorization_code",
                    "client_id": cfg.google_oauth_client_id,
                    "client_secret": _secret_value(cfg.google_oauth_client_secret),
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": code_verifier,
                },
            )
            if tok_resp.status_code != 200:
                raise OAuthError(401, "oauth_failed", "Google token exchange failed.")
            raw_id_token = str(tok_resp.json().get("id_token") or "")
            if not raw_id_token:
                raise OAuthError(401, "oauth_failed", "Google did not return an ID token.")
            return verify_google_id_token(
                raw_id_token,
                client_id=str(cfg.google_oauth_client_id),
                expected_nonce=expected_nonce,
            )

        if provider == "apple":
            client_secret = mint_apple_client_secret(cfg)
            tok_resp = await client.post(
                _APPLE_TOKEN_URL,
                data={
                    "grant_type": "authorization_code",
                    "client_id": cfg.apple_oauth_client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": code_verifier,
                },
            )
            if tok_resp.status_code != 200:
                raise OAuthError(401, "oauth_failed", "Apple token exchange failed.")
            raw_id_token = str(tok_resp.json().get("id_token") or "")
            if not raw_id_token:
                raise OAuthError(401, "oauth_failed", "Apple did not return an ID token.")
            jwks = await _fetch_apple_jwks()
            try:
                return verify_apple_id_token(
                    raw_id_token,
                    client_id=str(cfg.apple_oauth_client_id),
                    expected_nonce=expected_nonce,
                    jwks=jwks,
                    apple_user_json=apple_user_json,
                )
            except OAuthError as exc:
                if "Unknown Apple signing key ID" not in exc.message:
                    raise
                jwks = await _fetch_apple_jwks(force_refresh=True)
                return verify_apple_id_token(
                    raw_id_token,
                    client_id=str(cfg.apple_oauth_client_id),
                    expected_nonce=expected_nonce,
                    jwks=jwks,
                    apple_user_json=apple_user_json,
                )

    raise OAuthError(400, "oauth_failed", "Unsupported OAuth provider.")
