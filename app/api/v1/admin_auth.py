"""Admin sign-in (email/phone), forgot-password OTP, session CSRF & granular user access API."""

import hmac
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.admin.auth import (
    ADMIN_CSRF_HEADER,
    ADMIN_SESSION_COOKIE,
    ROLE_PERMISSIONS,
    AdminAccessRole,
    AdminAuthError,
    AdminAuthStore,
    AdminLoginRequest,
    AdminUserCreateRequest,
    AdminUserPublic,
    AdminUserUpdateRequest,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    get_admin_auth_store,
    mask_identifier,
    role_metadata,
)
from app.admin.captcha import verify_captcha_if_required
from app.admin.store import AdminOperationsStore, get_admin_store
from app.auth.iap import get_current_user
from app.auth.models import Role
from app.core.config import get_settings
from app.core.rate_limiter import check_auth_rate_limit, check_public_rate_limit, get_client_ip

logger = logging.getLogger(__name__)
auth_router = APIRouter(prefix="/admin", tags=["Admin Auth & Access Control"])

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class AdminActor:
    user_id: str
    email: str
    display_name: str
    access_role: AdminAccessRole
    permissions: Tuple[str, ...]
    auth_source: str  # "session_cookie" | "session_bearer" | "iap_admin"
    csrf_token: Optional[str] = None
    must_change_password: bool = False
    password_expired: bool = False
    password_change_required: bool = False
    password_expires_at: Optional[datetime] = None
    password_days_remaining: int = 45


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _extract_bearer(request: Request) -> str:
    hdr = request.headers.get("authorization", "")
    if hdr.lower().startswith("bearer "):
        return hdr[7:].strip()
    return ""


async def resolve_admin_actor(
    request: Request,
    *,
    allow_microservice_headers: bool = False,
) -> AdminActor:
    """Authenticates via opaque admin session (cookie/bearer) OR verified IAP/mock Role.ADMIN."""
    auth_store = get_admin_auth_store()
    cookie_token = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    bearer_token = _extract_bearer(request)

    if bearer_token:
        sess = auth_store.get_session(bearer_token)
        if sess is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin bearer session expired or revoked. Please sign in again.",
            )
        user, csrf = sess
        return AdminActor(
            user_id=user.user_id,
            email=user.email or user.phone_masked or user.user_id,
            display_name=user.display_name,
            access_role=user.access_role,
            permissions=tuple(user.permissions),
            auth_source="session_bearer",
            csrf_token=csrf,
            must_change_password=user.must_change_password,
            password_expired=user.password_expired,
            password_change_required=user.password_change_required,
            password_expires_at=user.password_expires_at,
            password_days_remaining=user.password_days_remaining,
        )

    if cookie_token:
        sess = auth_store.get_session(cookie_token)
        if sess is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin session expired or revoked. Please sign in again.",
            )
        user, csrf = sess
        if request.method.upper() in _MUTATING_METHODS:
            provided_csrf = request.headers.get(ADMIN_CSRF_HEADER, "")
            if not provided_csrf or not hmac.compare_digest(csrf, provided_csrf):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Missing or invalid CSRF token.",
                )
        return AdminActor(
            user_id=user.user_id,
            email=user.email or user.phone_masked or user.user_id,
            display_name=user.display_name,
            access_role=user.access_role,
            permissions=tuple(user.permissions),
            auth_source="session_cookie",
            csrf_token=csrf,
            must_change_password=user.must_change_password,
            password_expired=user.password_expired,
            password_change_required=user.password_change_required,
            password_expires_at=user.password_expires_at,
            password_days_remaining=user.password_days_remaining,
        )

    # Fallback: verified IAP JWT / mock auth Role.ADMIN maps to super_admin
    if allow_microservice_headers:
        from app.microservices.auth import require_internal_or_iap_user

        iap_user = await require_internal_or_iap_user(request)
    else:
        iap_user = await get_current_user(request)
    if iap_user.role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required.",
        )
    return AdminActor(
        user_id=iap_user.user_id,
        email=iap_user.email,
        display_name=iap_user.email.split("@", 1)[0],
        access_role=AdminAccessRole.SUPER_ADMIN,
        permissions=ROLE_PERMISSIONS[AdminAccessRole.SUPER_ADMIN],
        auth_source="iap_admin",
    )


def require_admin_permission(
    permission: str,
    *,
    allow_microservice_headers: bool = False,
    allow_password_change_pending: bool = False,
) -> Callable:
    async def _dep(request: Request) -> AdminActor:
        actor = await resolve_admin_actor(
            request, allow_microservice_headers=allow_microservice_headers
        )
        if not allow_password_change_pending and actor.password_change_required:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Password change required before accessing the admin console "
                    "(temporary password or 45-day expiration reached)."
                ),
            )
        if permission not in actor.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' is required for this action.",
            )
        return actor

    return _dep


_require_overview_allow_pw_dep = require_admin_permission(
    "overview", allow_password_change_pending=True
)
_require_users_dep = require_admin_permission("users_manage")


def _set_session_cookie(response: Response, raw_token: str) -> None:
    cfg = get_settings()
    response.set_cookie(
        key=ADMIN_SESSION_COOKIE,
        value=raw_token,
        max_age=cfg.admin_session_ttl_seconds,
        httponly=True,
        samesite="strict",
        secure=cfg.is_production,
        path="/",
    )


@auth_router.get("/auth/bootstrap-status", dependencies=[Depends(check_public_rate_limit)])
async def bootstrap_status(
    response: Response,
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
) -> Dict[str, Any]:
    _no_store(response)
    cfg = get_settings()
    return {
        "bootstrapped": auth_store.has_any_user(),
        "roles": role_metadata(),
        "otp_provider_configured": bool(
            cfg.admin_otp_webhook_url and cfg.admin_otp_webhook_url.get_secret_value().strip()
        ),
        "captcha_required": cfg.captcha_required,
    }


@auth_router.post("/auth/login", dependencies=[Depends(check_auth_rate_limit)])
async def admin_login(
    req: AdminLoginRequest,
    request: Request,
    response: Response,
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    _no_store(response)
    client_ip = get_client_ip(request)
    await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
    try:
        raw_token, csrf_token, user = auth_store.authenticate(
            req.identifier, req.password, client_ip=client_ip
        )
    except AdminAuthError as exc:
        logger.warning("AUDIT admin_login_failed status=%d", exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    _set_session_cookie(response, raw_token)
    ops_store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="admin_signed_in",
        target=user.access_role.value,
    )
    return {
        "user": user.model_dump(mode="json"),
        "csrf_token": csrf_token,
        "roles": role_metadata(),
    }


@auth_router.post("/auth/logout", dependencies=[Depends(check_public_rate_limit)])
async def admin_logout(
    request: Request,
    response: Response,
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
) -> Dict[str, str]:
    _no_store(response)
    token = request.cookies.get(ADMIN_SESSION_COOKIE, "") or _extract_bearer(request)
    if token:
        auth_store.revoke_session(token)
    response.delete_cookie(key=ADMIN_SESSION_COOKIE, path="/")
    return {"status": "signed_out"}


@auth_router.get("/auth/me", dependencies=[Depends(check_public_rate_limit)])
async def admin_me(
    response: Response,
    actor: AdminActor = Depends(_require_overview_allow_pw_dep),
) -> Dict[str, Any]:
    _no_store(response)
    return {
        "user": {
            "user_id": actor.user_id,
            "display_name": actor.display_name,
            "email": actor.email,
            "access_role": actor.access_role.value,
            "permissions": list(actor.permissions),
            "auth_source": actor.auth_source,
            "must_change_password": actor.must_change_password,
            "password_expired": actor.password_expired,
            "password_change_required": actor.password_change_required,
            "password_expires_at": (
                actor.password_expires_at.isoformat() if actor.password_expires_at else None
            ),
            "password_days_remaining": actor.password_days_remaining,
        },
        "csrf_token": actor.csrf_token,
        "password_max_age_days": get_settings().admin_password_max_age_days,
        "roles": role_metadata(),
    }


@auth_router.post("/auth/change-password", dependencies=[Depends(check_auth_rate_limit)])
async def admin_change_password(
    req: ChangePasswordRequest,
    request: Request,
    response: Response,
    actor: AdminActor = Depends(_require_overview_allow_pw_dep),
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    _no_store(response)
    if actor.auth_source == "iap_admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="IAP-managed accounts must rotate passwords through Google Workspace.",
        )
    try:
        new_token, new_csrf, updated_user = auth_store.change_password(
            actor.user_id,
            req.current_password,
            req.new_password,
            client_ip=get_client_ip(request),
        )
    except AdminAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    _set_session_cookie(response, new_token)
    ops_store.record_audit(
        actor_user_id=updated_user.user_id,
        actor_email=updated_user.email or updated_user.phone_masked or updated_user.user_id,
        action="admin_password_changed",
        target=f"expires_at={updated_user.password_expires_at.date().isoformat()}",
    )
    return {
        "user": updated_user.model_dump(mode="json"),
        "csrf_token": new_csrf,
        "password_max_age_days": get_settings().admin_password_max_age_days,
    }


@auth_router.post("/auth/forgot-password/request", dependencies=[Depends(check_auth_rate_limit)])
async def forgot_password_request(
    req: ForgotPasswordRequest,
    request: Request,
    response: Response,
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
) -> Dict[str, Any]:
    _no_store(response)
    client_ip = get_client_ip(request)
    await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
    try:
        return await auth_store.request_password_reset_otp(req.identifier, client_ip=client_ip)
    except AdminAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@auth_router.post("/auth/forgot-password/reset", dependencies=[Depends(check_auth_rate_limit)])
async def forgot_password_reset(
    req: ResetPasswordRequest,
    request: Request,
    response: Response,
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, str]:
    _no_store(response)
    client_ip = get_client_ip(request)
    await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
    try:
        uid = auth_store.reset_password_with_otp(req.identifier, req.otp, req.new_password)
    except AdminAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    kind = "email" if "@" in req.identifier else "phone"
    masked = mask_identifier(kind, req.identifier.strip())
    ops_store.record_audit(
        actor_user_id=uid,
        actor_email=masked,
        action="admin_password_reset_otp",
        target=f"{kind}:{masked}",
    )
    response.delete_cookie(key=ADMIN_SESSION_COOKIE, path="/")
    return {"status": "password_reset", "message": "Password updated. Please sign in again."}


@auth_router.get(
    "/users",
    response_model=List[AdminUserPublic],
    dependencies=[Depends(check_public_rate_limit)],
)
async def list_admin_users(
    response: Response,
    actor: AdminActor = Depends(_require_users_dep),
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
) -> List[AdminUserPublic]:
    del actor
    _no_store(response)
    return auth_store.list_users()


@auth_router.post(
    "/users",
    response_model=AdminUserPublic,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_public_rate_limit)],
)
async def create_admin_user(
    req: AdminUserCreateRequest,
    response: Response,
    actor: AdminActor = Depends(_require_users_dep),
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> AdminUserPublic:
    _no_store(response)
    try:
        created = auth_store.create_user(req)
    except AdminAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    ops_store.record_audit(
        actor_user_id=actor.user_id,
        actor_email=actor.email,
        action="admin_user_created",
        target=f"{created.user_id}:{created.access_role.value}",
    )
    return created


@auth_router.put(
    "/users/{user_id}",
    response_model=AdminUserPublic,
    dependencies=[Depends(check_public_rate_limit)],
)
async def update_admin_user(
    user_id: str,
    req: AdminUserUpdateRequest,
    response: Response,
    actor: AdminActor = Depends(_require_users_dep),
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> AdminUserPublic:
    _no_store(response)
    try:
        updated = auth_store.update_user(user_id, req)
    except AdminAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    ops_store.record_audit(
        actor_user_id=actor.user_id,
        actor_email=actor.email,
        action="admin_user_updated",
        target=f"{user_id}:{updated.access_role.value}:active={updated.is_active}",
    )
    return updated


@auth_router.delete("/users/{user_id}", dependencies=[Depends(check_public_rate_limit)])
async def delete_admin_user(
    user_id: str,
    response: Response,
    actor: AdminActor = Depends(_require_users_dep),
    auth_store: AdminAuthStore = Depends(get_admin_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, str]:
    _no_store(response)
    try:
        auth_store.delete_user(user_id)
    except AdminAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    ops_store.record_audit(
        actor_user_id=actor.user_id,
        actor_email=actor.email,
        action="admin_user_deleted",
        target=user_id,
    )
    return {"status": "deleted", "user_id": user_id}
