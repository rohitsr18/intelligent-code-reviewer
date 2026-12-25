import asyncio
import base64
import hashlib
import json
import logging
import math
import re
import time
import weakref
from typing import Any, Dict, Optional, Tuple, Union

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from fastapi import Header, HTTPException, Request, status

from app.auth.models import AuthenticatedUser, Role
from app.core.config import get_settings

logger = logging.getLogger(__name__)

IAP_ISSUER = "https://cloud.google.com/iap"
IAP_JWK_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"
ALLOWED_ALGORITHMS = {"ES256", "RS256"}
CLOCK_SKEW_LEEWAY_SECONDS = 30

# In-memory cache for Google IAP public signing keys
_cached_jwk_keys: Optional[Dict[str, Any]] = None
_jwk_cached_at: float = 0.0
_jwk_last_fail_at: float = 0.0
_jwk_locks: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = (
    weakref.WeakKeyDictionary()
)
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
JWK_CACHE_TTL = 3600  # 1 hour
JWK_MAX_STALE_SECONDS = 86400  # 24 hours max staleness if Google endpoint fails
JWK_FORCE_REFRESH_COOLDOWN = 60  # seconds
JWK_FAILURE_BACKOFF_SECONDS = 15  # seconds
MAX_IAP_JWT_BYTES = 16_384


def _get_jwk_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _jwk_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _jwk_locks[loop] = lock
    return lock


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not _B64URL_RE.fullmatch(segment):
        raise ValueError("Invalid base64url segment")
    rem = len(segment) % 4
    if rem == 1:
        raise ValueError("Invalid base64url length")
    if rem:
        segment += "=" * (4 - rem)
    return base64.urlsafe_b64decode(segment.encode("ascii"))


def _reject_json_constants(val: str) -> None:
    raise ValueError(f"Invalid JSON numeric constant: {val}")


def _int_from_b64url(value: str) -> int:
    return int.from_bytes(_b64url_decode(value), byteorder="big")


def _load_public_key(key_material: Union[str, bytes, Dict[str, Any]], alg: str):
    """Loads an EC or RSA public key from PEM string/bytes or JWK dictionary."""
    if isinstance(key_material, (str, bytes)):
        pem_bytes = key_material.encode("utf-8") if isinstance(key_material, str) else key_material
        pub_key = serialization.load_pem_public_key(pem_bytes)
    elif isinstance(key_material, dict):
        kty = key_material.get("kty")
        if kty == "EC" and alg == "ES256":
            crv = key_material.get("crv")
            if crv != "P-256":
                raise ValueError(f"Unsupported EC curve: {crv}")
            x = _int_from_b64url(key_material["x"])
            y = _int_from_b64url(key_material["y"])
            pub_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        elif kty == "RSA" and alg == "RS256":
            n = _int_from_b64url(key_material["n"])
            e = _int_from_b64url(key_material["e"])
            pub_key = rsa.RSAPublicNumbers(e, n).public_key()
        else:
            raise ValueError(f"Unsupported JWK kty/alg combination: {kty}/{alg}")
    else:
        raise ValueError("Unsupported key material type")

    if alg == "ES256" and not isinstance(pub_key, ec.EllipticCurvePublicKey):
        raise ValueError("Key type does not match ES256 algorithm")
    if alg == "RS256" and not isinstance(pub_key, rsa.RSAPublicKey):
        raise ValueError("Key type does not match RS256 algorithm")
    return pub_key


def _no_duplicate_keys_hook(pairs):
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key in JWT: {k}")
        obj[k] = v
    return obj


def _decode_jwt_segments(token: str) -> Tuple[Dict[str, Any], Dict[str, Any], bytes, bytes]:
    if not token or not isinstance(token, str) or len(token) > MAX_IAP_JWT_BYTES:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        )
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed IAP token assertion",
        )
    try:
        header = json.loads(
            _b64url_decode(parts[0]).decode("utf-8"),
            parse_constant=_reject_json_constants,
            object_pairs_hook=_no_duplicate_keys_hook,
        )
        claims = json.loads(
            _b64url_decode(parts[1]).decode("utf-8"),
            parse_constant=_reject_json_constants,
            object_pairs_hook=_no_duplicate_keys_hook,
        )
        signature = _b64url_decode(parts[2])
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed IAP token encoding",
        ) from e

    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed IAP token payload",
        )
    if "crit" in header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unsupported critical JWT header parameter",
        )
    typ = header.get("typ")
    if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token type",
        )

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    return header, claims, signing_input, signature


def _find_key_by_kid(public_keys: Dict[str, Any], kid: Optional[Any]):
    if not kid or not isinstance(kid, str):
        return None
    if isinstance(public_keys, dict) and "keys" in public_keys:
        keys_list = public_keys.get("keys")
        if not isinstance(keys_list, list):
            return None
        for k in keys_list:
            if isinstance(k, dict) and k.get("kid") == kid:
                return k
        return None
    if isinstance(public_keys, dict) and kid in public_keys:
        return public_keys[kid]
    return None


async def get_iap_public_keys(
    client: Optional[httpx.AsyncClient] = None,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    global _cached_jwk_keys, _jwk_cached_at, _jwk_last_fail_at
    now = time.monotonic()
    if not force_refresh and _cached_jwk_keys and (now - _jwk_cached_at < JWK_CACHE_TTL):
        return _cached_jwk_keys

    async with _get_jwk_lock():
        now = time.monotonic()
        if not force_refresh and _cached_jwk_keys and (now - _jwk_cached_at < JWK_CACHE_TTL):
            return _cached_jwk_keys
        if (
            force_refresh
            and _cached_jwk_keys
            and (now - _jwk_cached_at < JWK_FORCE_REFRESH_COOLDOWN)
        ):
            return _cached_jwk_keys
        if _jwk_last_fail_at > 0.0 and (now - _jwk_last_fail_at < JWK_FAILURE_BACKOFF_SECONDS):
            if _cached_jwk_keys and (now - _jwk_cached_at < JWK_MAX_STALE_SECONDS):
                return _cached_jwk_keys
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to fetch IAP verification keys",
            )

        try:
            if client:
                res = await client.get(IAP_JWK_URL, timeout=5.0)
            else:
                async with httpx.AsyncClient() as c:
                    res = await c.get(IAP_JWK_URL, timeout=5.0)
            res.raise_for_status()
            data = res.json()
            if (
                not isinstance(data, dict)
                or not isinstance(data.get("keys"), list)
                or len(data["keys"]) == 0
            ):
                raise ValueError("Invalid or empty JWK document structure")
            _cached_jwk_keys = data
            _jwk_cached_at = now
            _jwk_last_fail_at = 0.0
            return _cached_jwk_keys
        except Exception as e:
            _jwk_last_fail_at = now
            logger.warning("Failed to refresh Google IAP public keys: %s", str(e)[:200])
            if _cached_jwk_keys and (now - _jwk_cached_at < JWK_MAX_STALE_SECONDS):
                return _cached_jwk_keys
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to fetch IAP verification keys",
            ) from e


def resolve_role(email: str, claims: Dict[str, Any], *, is_mock: bool = False) -> Role:
    """Resolve user role strictly from server-side allowlists.

    Untrusted JWT 'role' claims are ignored outside explicit dev/test mock header paths.
    """
    settings = get_settings()
    email_lower = (email or "").strip().lower()
    if email_lower in {admin.strip().lower() for admin in settings.admin_emails}:
        return Role.ADMIN
    if email_lower in {rev.strip().lower() for rev in settings.reviewer_emails}:
        return Role.REVIEWER

    # Only honor explicit role claim on verified local mock-header paths (never from signed JWTs)
    if is_mock and settings.is_local_env and settings.enable_mock_auth:
        mock_role = str(claims.get("role", "")).strip().lower()
        if mock_role == "admin":
            return Role.ADMIN
        if mock_role == "reviewer":
            return Role.REVIEWER

    return Role.ENGINEER


def _verify_signature(pub_key: Any, alg: str, signing_input: bytes, signature: bytes) -> None:
    if alg == "ES256":
        if len(signature) != 64:
            raise InvalidSignature("Invalid ES256 raw signature length")
        r = int.from_bytes(signature[:32], byteorder="big")
        s = int.from_bytes(signature[32:], byteorder="big")
        der_sig = encode_dss_signature(r, s)
        pub_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
    elif alg == "RS256":
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise InvalidSignature(f"Unsupported algorithm: {alg}")


async def verify_iap_token(
    token: str,
    expected_audience: Optional[str] = None,
    public_keys: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    header, claims, signing_input, signature = _decode_jwt_segments(token)

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALLOWED_ALGORITHMS:
        logger.warning("Rejected IAP token with disallowed algorithm: %s", str(alg)[:64])
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        )

    kid = header.get("kid")
    using_external_keys = public_keys is None
    if using_external_keys:
        public_keys = await get_iap_public_keys()
    if public_keys is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="IAP verification keys unavailable",
        )

    key = _find_key_by_kid(public_keys, kid)
    if not key and using_external_keys:
        # Handle Google signing key rotation with a single cooldown-guarded refresh
        public_keys = await get_iap_public_keys(force_refresh=True)
        key = _find_key_by_kid(public_keys, kid)

    if not key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unknown or expired IAP key ID",
        )

    try:
        if isinstance(key, dict):
            jwk_use = key.get("use")
            if jwk_use is not None and jwk_use != "sig":
                raise ValueError("JWK key use must be 'sig'")
            jwk_alg = key.get("alg")
            if jwk_alg is not None and jwk_alg != alg:
                raise ValueError("JWK key alg does not match JWT header alg")
        pub_key = _load_public_key(key, alg)
        _verify_signature(pub_key, alg, signing_input, signature)
    except (InvalidSignature, ValueError, KeyError, TypeError) as e:
        logger.warning("IAP token signature verification failed: %s", e)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        ) from e

    # Claim validations (iss, aud, exp, nbf, iat)
    def _is_valid_ts(val: Any) -> bool:
        return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)

    now = time.time()
    iss = claims.get("iss")
    if iss != IAP_ISSUER:
        logger.warning("IAP token issuer mismatch: %s", str(iss)[:64])
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        )

    exp = claims.get("exp")
    if (
        not isinstance(exp, (int, float))
        or isinstance(exp, bool)
        or not math.isfinite(exp)
        or now > exp + CLOCK_SKEW_LEEWAY_SECONDS
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        )

    nbf = claims.get("nbf")
    if nbf is not None and (not _is_valid_ts(nbf) or now + CLOCK_SKEW_LEEWAY_SECONDS < nbf):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        )

    iat = claims.get("iat")
    if iat is not None and (not _is_valid_ts(iat) or iat > now + CLOCK_SKEW_LEEWAY_SECONDS):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid IAP token assertion",
        )

    if expected_audience is not None:
        aud = claims.get("aud")
        aud_matches = (isinstance(aud, str) and aud == expected_audience) or (
            isinstance(aud, list) and expected_audience in aud
        )
        if not expected_audience.strip() or not aud_matches:
            logger.warning("IAP token audience mismatch")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid IAP token assertion",
            )

    return claims


def _normalize_header(value: Any, request: Request, name: str) -> Optional[str]:
    if isinstance(value, str):
        return value
    headers = getattr(request, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        raw = headers.get(name)
        if isinstance(raw, str):
            return raw
    return None


def _enforce_hosted_domain(claims: Dict[str, Any]) -> None:
    settings = get_settings()
    if not settings.allowed_hosted_domains:
        return
    raw_hd = claims.get("hd")
    hd = raw_hd.strip().lower() if isinstance(raw_hd, str) else ""
    allowed = {d.strip().lower() for d in settings.allowed_hosted_domains}
    if not hd or hd not in allowed:
        logger.warning("Rejected IAP user with disallowed hosted domain: %s", (hd or "<none>")[:64])
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access restricted to authorized organization domains",
        )


def _attach_user_state(request: Request, user: AuthenticatedUser) -> AuthenticatedUser:
    state = getattr(request, "state", None)
    if state is not None:
        try:
            state.user_id = user.user_id
            state.user_role = user.role.value
        except Exception:
            pass
    return user


async def get_current_user(
    request: Request,
    x_goog_iap_jwt_assertion: Optional[str] = Header(None, alias="x-goog-iap-jwt-assertion"),
    x_mock_user_email: Optional[str] = Header(None, alias="x-mock-user-email"),
    x_mock_user_role: Optional[str] = Header(None, alias="x-mock-user-role"),
    x_mock_user_id: Optional[str] = Header(None, alias="x-mock-user-id"),
) -> AuthenticatedUser:
    settings = get_settings()

    x_goog_iap_jwt_assertion = _normalize_header(
        x_goog_iap_jwt_assertion, request, "x-goog-iap-jwt-assertion"
    )
    x_mock_user_email = _normalize_header(x_mock_user_email, request, "x-mock-user-email")
    x_mock_user_role = _normalize_header(x_mock_user_role, request, "x-mock-user-role")
    x_mock_user_id = _normalize_header(x_mock_user_id, request, "x-mock-user-id")

    # Local development or testing mode (explicitly gated; never active in production/staging)
    if not settings.iap_enabled and settings.is_local_env:
        # If an IAP token was provided, ALWAYS verify it strictly without falling back to mock headers
        if x_goog_iap_jwt_assertion:
            claims = await verify_iap_token(
                x_goog_iap_jwt_assertion,
                expected_audience=settings.iap_audience,
            )
            _enforce_hosted_domain(claims)
            email = claims.get("email")
            if not isinstance(email, str) or not email.strip():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="IAP token missing email claim",
                )
            sub_raw = claims.get("sub")
            sub = sub_raw if isinstance(sub_raw, str) and sub_raw.strip() else email
            role = resolve_role(email, claims, is_mock=True)
            return _attach_user_state(
                request,
                AuthenticatedUser(
                    user_id=sub,
                    email=email,
                    role=role,
                    hosted_domain=claims.get("hd") if isinstance(claims.get("hd"), str) else None,
                    claims=claims,
                ),
            )

        # Mock headers honored ONLY when explicitly enabled in dev/test
        if settings.enable_mock_auth:
            email = x_mock_user_email or "developer@company.local"
            claims = {"dev_mode": True}
            if x_mock_user_role:
                claims["role"] = x_mock_user_role.lower()
            role = resolve_role(email, claims, is_mock=True)
            email_digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:8]
            local_part = re.sub(r"[^a-zA-Z0-9._-]", "", email.split("@")[0])[:32] or "user"
            user_id = x_mock_user_id or f"dev-user-{local_part}-{email_digest}"
            return _attach_user_state(
                request,
                AuthenticatedUser(
                    user_id=user_id,
                    email=email,
                    role=role,
                    hosted_domain="company.local",
                    claims=claims,
                ),
            )

        # Local UI convenience with minimal least-privilege ENGINEER role (mock headers ignored)
        return _attach_user_state(
            request,
            AuthenticatedUser(
                user_id="dev-user-developer",
                email="developer@company.local",
                role=Role.ENGINEER,
                hosted_domain="company.local",
                claims={"dev_mode": True},
            ),
        )

    # Production / enforced IAP mode: fail closed
    if not settings.iap_audience or not settings.iap_audience.strip():
        logger.error("IAP enforced without IAP_AUDIENCE configured")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is misconfigured",
        )

    if not x_goog_iap_jwt_assertion:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required x-goog-iap-jwt-assertion header",
        )

    claims = await verify_iap_token(
        x_goog_iap_jwt_assertion,
        expected_audience=settings.iap_audience,
    )
    _enforce_hosted_domain(claims)

    email = claims.get("email")
    if not isinstance(email, str) or not email.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="IAP token missing email claim",
        )

    sub_raw = claims.get("sub")
    sub = sub_raw if isinstance(sub_raw, str) and sub_raw.strip() else email
    role = resolve_role(email, claims)

    return _attach_user_state(
        request,
        AuthenticatedUser(
            user_id=sub,
            email=email,
            role=role,
            hosted_domain=claims.get("hd") if isinstance(claims.get("hd"), str) else None,
            claims=claims,
        ),
    )


def reset_jwk_cache() -> None:
    """Helper for isolated unit tests."""
    global _cached_jwk_keys, _jwk_cached_at, _jwk_last_fail_at
    _cached_jwk_keys = None
    _jwk_cached_at = 0.0
    _jwk_last_fail_at = 0.0
