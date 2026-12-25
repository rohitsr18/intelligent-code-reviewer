"""Inter-service OIDC / shared-token authentication and verified actor propagation."""

import hmac
import logging
import re
import threading
import time
from typing import Dict, Optional, Tuple

from fastapi import HTTPException, Request, status

from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser, Role
from app.microservices.config import MicroservicesSettings, get_microservices_settings

logger = logging.getLogger(__name__)

INTERNAL_TOKEN_HEADER = "X-Internal-Service-Token"
ACTOR_USER_ID_HEADER = "X-Actor-User-Id"
ACTOR_EMAIL_HEADER = "X-Actor-Email"
ACTOR_ROLE_HEADER = "X-Actor-Role"
ACTOR_HD_HEADER = "X-Actor-HD"
REQUEST_ID_HEADER = "X-Request-ID"

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_VALID_ROLES = {r.value: r for r in Role}

# Bounded OIDC ID token cache (audience -> (token, expires_at_monotonic))
_OIDC_CACHE_LOCK = threading.Lock()
_OIDC_TOKEN_CACHE: Dict[str, Tuple[str, float]] = {}
_OIDC_TTL_SECONDS = 300.0


def _sanitize_header_val(raw: str, max_len: int = 256) -> str:
    return _CONTROL_CHAR_RE.sub("", str(raw or "")).strip()[:max_len]


def headers_from_actor(user: AuthenticatedUser) -> Dict[str, str]:
    headers = {
        ACTOR_USER_ID_HEADER: _sanitize_header_val(user.user_id, 128),
        ACTOR_EMAIL_HEADER: _sanitize_header_val(user.email, 254),
        ACTOR_ROLE_HEADER: user.role.value,
    }
    if user.hosted_domain:
        headers[ACTOR_HD_HEADER] = _sanitize_header_val(user.hosted_domain, 128)
    return headers


def actor_from_headers(request: Request) -> Optional[AuthenticatedUser]:
    user_id = _sanitize_header_val(request.headers.get(ACTOR_USER_ID_HEADER, ""), 128)
    email = _sanitize_header_val(request.headers.get(ACTOR_EMAIL_HEADER, ""), 254)
    role_raw = _sanitize_header_val(request.headers.get(ACTOR_ROLE_HEADER, "engineer"), 32).lower()
    if not user_id or not email:
        return None
    role = _VALID_ROLES.get(role_raw)
    if role is None:
        return None
    hd_raw = _sanitize_header_val(request.headers.get(ACTOR_HD_HEADER, ""), 128)
    return AuthenticatedUser(
        user_id=user_id,
        email=email,
        role=role,
        hosted_domain=hd_raw or None,
    )


def _fetch_gcp_id_token(audience: str) -> str:
    now = time.monotonic()
    with _OIDC_CACHE_LOCK:
        cached = _OIDC_TOKEN_CACHE.get(audience)
        if cached and cached[1] > now:
            return cached[0]

    from google.auth.transport import requests as grequests
    from google.oauth2 import id_token

    token = str(id_token.fetch_id_token(grequests.Request(), audience))
    with _OIDC_CACHE_LOCK:
        _OIDC_TOKEN_CACHE[audience] = (token, now + _OIDC_TTL_SECONDS)
    return token


def build_internal_auth_headers(
    target_url: str,
    *,
    settings: Optional[MicroservicesSettings] = None,
) -> Dict[str, str]:
    cfg = settings or get_microservices_settings()
    mode = cfg.resolved_auth_mode()
    if mode == "none":
        return {}
    if mode == "shared_secret":
        secret = cfg.internal_service_token.get_secret_value() if cfg.internal_service_token else ""
        if not secret:
            raise RuntimeError("INTERNAL_SERVICE_TOKEN is required in shared_secret auth mode.")
        return {INTERNAL_TOKEN_HEADER: secret}
    if mode == "oidc":
        audience = cfg.internal_oidc_audience or target_url.rstrip("/")
        token = _fetch_gcp_id_token(audience)
        return {"Authorization": f"Bearer {token}"}
    raise RuntimeError(f"Unsupported internal auth mode: {mode!r}")


def _verify_internal_caller_sync(request: Request, cfg: MicroservicesSettings) -> bool:
    mode = cfg.resolved_auth_mode()
    if mode == "none":
        return True
    if mode == "shared_secret":
        expected = (
            cfg.internal_service_token.get_secret_value() if cfg.internal_service_token else ""
        )
        provided = request.headers.get(INTERNAL_TOKEN_HEADER, "")
        return bool(expected and provided and hmac.compare_digest(expected, provided))
    if mode == "oidc":
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return False
        token = auth_header[7:].strip()
        if not token:
            return False
        audience = cfg.internal_oidc_audience or str(request.base_url).rstrip("/")
        try:
            from google.auth.transport import requests as grequests
            from google.oauth2 import id_token

            claims = id_token.verify_oauth2_token(token, grequests.Request(), audience)
            return bool(claims and claims.get("sub"))
        except Exception as exc:
            logger.warning("Internal OIDC verification rejected (%s)", type(exc).__name__)
            return False
    return False


async def verify_internal_request(request: Request) -> None:
    """FastAPI dependency rejecting unauthenticated calls to internal service endpoints."""
    cfg = get_microservices_settings()
    if not _verify_internal_caller_sync(request, cfg):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Internal service authentication failed.",
        )


async def require_internal_or_iap_user(request: Request) -> AuthenticatedUser:
    """Resolves actor strictly from verified gateway headers OR direct IAP/mock authentication.

    Never trusts X-Actor-* headers unless internal caller authentication succeeds.
    """
    cfg = get_microservices_settings()
    mode = cfg.resolved_auth_mode()
    has_actor_headers = bool(
        request.headers.get(ACTOR_USER_ID_HEADER) and request.headers.get(ACTOR_EMAIL_HEADER)
    )
    if has_actor_headers and mode != "none":
        if not _verify_internal_caller_sync(request, cfg):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Untrusted internal actor headers rejected.",
            )
        actor = actor_from_headers(request)
        if actor is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed internal actor headers.",
            )
        return actor

    if has_actor_headers and mode == "none":
        actor = actor_from_headers(request)
        if actor is not None:
            return actor

    return await get_current_user(request)
