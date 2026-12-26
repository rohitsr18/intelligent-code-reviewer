"""Public product website, customer auth, subscription gating & OS-specific download API.

Security guarantees:
- Customer sessions (`cs_user_session`, `X-User-CSRF`) are strictly isolated from admin auth.
- `POST /api/v1/public/subscribe` REQUIRES a signed-in customer (`401` otherwise).
- Pricing, discounts, currency, and taxes are ALWAYS computed server-side.
- `GET /api/v1/public/downloads/{platform}` strictly requires an ACTIVE subscription owned by
  the signed-in customer matching the requested OS (`402` unpaid, `403` wrong OS).
"""

import hmac
import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, field_validator, model_validator

from app.admin.alerts import AlertEngine, get_alert_engine
from app.admin.captcha import verify_captcha_if_required
from app.admin.catalog import (
    PLATFORM_CATALOG,
    build_public_catalog,
    build_public_quote,
    parse_regional_pricing_overrides,
)
from app.admin.downloads import build_platform_package
from app.admin.geo import detect_geo_country
from app.admin.models import (
    PaymentCreateRequest,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionMemberCreateRequest,
    SubscriptionRecord,
    SubscriptionStatus,
    _reject_raw_pan,
)
from app.admin.oauth import (
    OAUTH_BIND_COOKIE,
    OAUTH_FLOW_TTL_SECONDS,
    OAUTH_PROVIDERS,
    OAuthError,
    OAuthFlowStore,
    build_authorization_url,
    exchange_code_for_identity,
    get_oauth_flow_store,
    is_provider_configured,
    list_provider_status,
)
from app.admin.store import AdminOperationsStore, SubscriptionMemberError, get_admin_store
from app.admin.tax import normalize_country_code, validate_tax_id
from app.admin.user_auth import (
    USER_CSRF_HEADER,
    USER_SESSION_COOKIE,
    CustomerAuthError,
    CustomerAuthStore,
    CustomerChangePasswordRequest,
    CustomerLoginRequest,
    CustomerPhoneUpdateRequest,
    CustomerPublic,
    CustomerRegisterRequest,
    allowed_download_platforms,
    get_customer_auth_store,
)
from app.auth.subscription_gate import get_subscription_access_state, is_subscription_entitled
from app.core.config import get_settings
from app.core.pricing import (
    CARD_BRAND_LABELS,
    TRIAL_DAYS,
    TRIAL_DUNNING_RETRY_OFFSETS_HOURS,
    is_payment_method_allowed_for_country,
)
from app.core.rate_limiter import check_auth_rate_limit, check_public_rate_limit, get_client_ip

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/public", tags=["Public Website, Auth & Checkout"])

_EMAIL_SAFE_RE = re.compile(r"^[^@\s\r\n]{1,64}@[^@\s\r\n]+\.[^@\s\r\n]{2,}$")
_IDEM_KEY_SAFE_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_idem_lock = threading.Lock()
_idem_results: Dict[str, Dict[str, Any]] = {}
_MAX_IDEM_KEYS = 2000


def _mask_email(raw_email: str) -> str:
    local, domain = raw_email.split("@", 1)
    if len(local) <= 2:
        masked_local = f"{local[:1]}***"
    else:
        masked_local = f"{local[:2]}***{local[-1:]}"
    return f"{masked_local}@{domain}"


def _set_no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _set_user_cookie(response: Response, raw_token: str) -> None:
    cfg = get_settings()
    response.set_cookie(
        key=USER_SESSION_COOKIE,
        value=raw_token,
        max_age=cfg.user_session_ttl_seconds,
        httponly=True,
        samesite="strict",
        secure=cfg.is_production,
        path="/",
    )


def _extract_bearer(request: Request) -> str:
    hdr = request.headers.get("authorization", "")
    if hdr.lower().startswith("bearer "):
        return hdr[7:].strip()
    return ""


async def require_customer_user(request: Request) -> CustomerPublic:
    """Validates isolated customer session cookie (+ CSRF on mutations) or Bearer token."""
    store = get_customer_auth_store()
    bearer = _extract_bearer(request)
    if bearer:
        sess = store.get_session(bearer)
        if sess is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Please sign in to continue.",
            )
        return sess[0]

    cookie_tok = request.cookies.get(USER_SESSION_COOKIE, "")
    if not cookie_tok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sign in required before subscribing or downloading.",
        )
    sess = store.get_session(cookie_tok)
    if sess is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or revoked. Please sign in again.",
        )
    user, csrf = sess
    if request.method.upper() in _MUTATING_METHODS:
        provided = request.headers.get(USER_CSRF_HEADER, "")
        if not provided or not hmac.compare_digest(csrf, provided):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing or invalid CSRF token.",
            )
    return user


def _is_entitled_sub(sub: SubscriptionRecord) -> bool:
    return is_subscription_entitled(sub)


def _eligible_member_email(user: CustomerPublic) -> Optional[str]:
    if not user.email:
        return None
    if get_settings().is_production and not user.email_verified:
        return None
    return user.email.strip().lower()


def _build_entitlement(user: CustomerPublic, store: AdminOperationsStore) -> Dict[str, Any]:
    store.expire_ended_subscriptions()
    mine: List[SubscriptionRecord] = [
        s for s in store.list_subscriptions() if s.owner_user_id == user.user_id
    ]
    mine_ids = {s.subscription_id for s in mine}
    member_email = _eligible_member_email(user)
    shared: List[SubscriptionRecord] = (
        [
            s
            for s in store.list_member_subscriptions(member_email)
            if s.subscription_id not in mine_ids
        ]
        if member_email
        else []
    )
    entitled_owned = [s for s in mine if _is_entitled_sub(s)]
    allowed_set = set()
    for sub in entitled_owned + shared:
        allowed_set.update(allowed_download_platforms(sub.platform))

    subs_out: List[Dict[str, Any]] = []
    for s in mine:
        subs_out.append(
            {
                "subscription_id": s.subscription_id,
                "org_id": s.org_id,
                "org_name": s.org_name,
                "plan_tier": s.plan_tier,
                "platform": s.platform,
                "billing_cycle": s.billing_cycle,
                "status": s.status.value,
                "access_role": "admin" if s.plan_tier == "business" else "owner",
                "country_code": s.country_code,
                "currency": s.currency,
                "minor_unit_exponent": s.minor_unit_exponent,
                "total_with_tax_minor": s.total_with_tax_minor,
                "seats": s.seats,
                "max_member_users": s.max_member_users,
                "members_count": s.members_count,
                "card_brand": s.card_brand,
                "card_last4": s.card_last4,
                "trial_days": s.trial_days,
                "trial_ends_at": s.trial_ends_at.isoformat() if s.trial_ends_at else None,
                "current_period_end": (
                    s.current_period_end.isoformat() if s.current_period_end else None
                ),
                "next_charge_at": s.next_charge_at.isoformat() if s.next_charge_at else None,
                "payment_attempts": s.payment_attempts,
                "max_payment_attempts": s.max_payment_attempts,
                "canceled_at": s.canceled_at.isoformat() if s.canceled_at else None,
                "cancellation_reason": s.cancellation_reason,
                "auto_renew": s.auto_renew,
                "cancel_at_period_end": s.cancel_at_period_end,
                "payment_confirmed": s.payment_confirmed,
                "payment_confirmed_at": (
                    s.payment_confirmed_at.isoformat() if s.payment_confirmed_at else None
                ),
                "confirmation_email_sent_at": (
                    s.confirmation_email_sent_at.isoformat()
                    if s.confirmation_email_sent_at
                    else None
                ),
                "allowed_downloads": (
                    allowed_download_platforms(s.platform) if _is_entitled_sub(s) else []
                ),
            }
        )
    # Shared Business team members inherit downloads without exposing admin billing/card data.
    for s in shared:
        subs_out.append(
            {
                "subscription_id": s.subscription_id,
                "org_id": s.org_id,
                "org_name": s.org_name,
                "plan_tier": s.plan_tier,
                "platform": s.platform,
                "billing_cycle": s.billing_cycle,
                "status": s.status.value,
                "access_role": "member",
                "country_code": s.country_code,
                "currency": s.currency,
                "minor_unit_exponent": s.minor_unit_exponent,
                "total_with_tax_minor": 0,
                "seats": s.seats,
                "max_member_users": 0,
                "members_count": 0,
                "card_brand": None,
                "card_last4": None,
                "trial_days": s.trial_days,
                "trial_ends_at": s.trial_ends_at.isoformat() if s.trial_ends_at else None,
                "current_period_end": (
                    s.current_period_end.isoformat() if s.current_period_end else None
                ),
                "next_charge_at": None,
                "payment_attempts": 0,
                "max_payment_attempts": 0,
                "canceled_at": None,
                "cancellation_reason": None,
                "auto_renew": False,
                "cancel_at_period_end": False,
                "allowed_downloads": allowed_download_platforms(s.platform),
            }
        )

    access = get_subscription_access_state(user, store)
    return {
        "has_active_subscription": bool(entitled_owned or shared),
        "access_code": access["code"],
        "subscription_ended": access["code"] == "SUBSCRIPTION_EXPIRED",
        "ended_at": access["ended_at"],
        "access_until": access["access_until"],
        "notification_message": access["notification_message"],
        "notification_severity": access["notification_severity"],
        "trial_eligible": not store.has_used_trial(user.user_id),
        "trial_days": TRIAL_DAYS,
        "allowed_platforms": sorted(allowed_set),
        "subscriptions": subs_out,
    }


class PublicQuoteRequest(BaseModel):
    plan_tier: str = Field(..., pattern=r"^(individual|business)$")
    country_code: str = Field(default="US", min_length=2, max_length=2)
    seats: int = Field(default=1, ge=1, le=1000)
    billing_cycle: str = Field(default="monthly", pattern=r"^(monthly|annual)$")
    platform: str = Field(default="both", pattern=r"^(macos|windows|both)$")
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False
    card_brand: Optional[str] = Field(
        default=None, pattern=r"^(visa|mastercard|amex|jcb|diners|rupay|upi)$"
    )

    @field_validator("country_code")
    @classmethod
    def check_country(cls, v: str) -> str:
        return normalize_country_code(v)

    @field_validator("customer_tax_id")
    @classmethod
    def check_tax_id(cls, v: Optional[str]) -> Optional[str]:
        return validate_tax_id(v)


class PublicSubscribeRequest(BaseModel):
    org_id: Optional[str] = Field(
        default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    )
    org_name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    contact_email: str = Field(..., min_length=5, max_length=160)
    plan_tier: str = Field(..., pattern=r"^(individual|business)$")
    country_code: str = Field(default="US", min_length=2, max_length=2)
    seats: int = Field(default=1, ge=1, le=1000)
    billing_cycle: str = Field(default="monthly", pattern=r"^(monthly|annual)$")
    platform: str = Field(default="both", pattern=r"^(macos|windows|both)$")
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False
    card_brand: str = Field(
        default="visa", pattern=r"^(visa|mastercard|amex|jcb|diners|rupay|upi)$"
    )
    card_last4: Optional[str] = Field(default=None, pattern=r"^\d{4}$")
    masked_payment_method: Optional[str] = Field(default=None, max_length=64)
    accepted_terms: bool = Field(...)
    accepted_trial_terms: bool = Field(default=True)

    @field_validator("org_id", "org_name", mode="before")
    @classmethod
    def blank_org_to_none(cls, v: Any) -> Any:
        if isinstance(v, str) and not v.strip():
            return None
        return v.strip() if isinstance(v, str) else v

    @field_validator("country_code")
    @classmethod
    def check_country(cls, v: str) -> str:
        return normalize_country_code(v)

    @field_validator("contact_email")
    @classmethod
    def check_email(cls, v: str) -> str:
        cleaned = v.strip()
        if not _EMAIL_SAFE_RE.fullmatch(cleaned):
            raise ValueError("Provide a valid contact email address.")
        return cleaned.lower()

    @field_validator("org_name", "masked_payment_method")
    @classmethod
    def check_no_pan(cls, v: Optional[str]) -> Optional[str]:
        return _reject_raw_pan(v)

    @field_validator("customer_tax_id")
    @classmethod
    def check_tax_id(cls, v: Optional[str]) -> Optional[str]:
        return validate_tax_id(v)

    @field_validator("accepted_terms", "accepted_trial_terms")
    @classmethod
    def check_terms(cls, v: bool) -> bool:
        if not v:
            raise ValueError(
                "You must accept the terms, privacy notice, and recurring billing authorization."
            )
        return v

    @model_validator(mode="after")
    def check_regional_payment_method(self) -> "PublicSubscribeRequest":
        if self.plan_tier == "business":
            if not self.org_id or not self.org_name:
                raise ValueError(
                    "Organization ID and Organization Name are required for Business subscriptions."
                )
        if not is_payment_method_allowed_for_country(self.card_brand, self.country_code):
            raise ValueError(
                f"Payment method '{self.card_brand}' is only available in India and UPI-enabled countries."
            )
        if self.card_brand == "upi" and self.card_last4:
            raise ValueError("Card last-4 digits must not be provided for UPI payments.")
        return self


_VARY_GEO_HEADER = (
    "CF-IPCountry, X-Client-Geo-Country, X-AppEngine-Country, "
    "CloudFront-Viewer-Country, X-Vercel-IP-Country"
)


@router.get("/geo", dependencies=[Depends(check_public_rate_limit)])
async def get_detected_geo(request: Request, response: Response) -> Dict[str, Any]:
    """Returns server-detected geographical country (never trusts client locale/query hints)."""
    _set_no_store(response)
    settings = get_settings()
    geo = detect_geo_country(
        request.headers,
        trust_geo_headers=settings.trust_geo_headers,
        default_country=settings.default_geo_country,
    )
    return geo.to_dict(price_protection_mode=settings.geo_price_protection_mode)


@router.get("/catalog", dependencies=[Depends(check_public_rate_limit)])
async def get_public_catalog(
    request: Request,
    response: Response,
    country: Optional[str] = Query(default=None, min_length=2, max_length=2),
) -> Dict[str, Any]:
    """Returns localized plans, macOS/Windows metadata, features, and country taxes."""
    settings = get_settings()
    geo = detect_geo_country(
        request.headers,
        trust_geo_headers=settings.trust_geo_headers,
        default_country=settings.default_geo_country,
    )
    display_country = country if country else geo.country_code
    overrides = parse_regional_pricing_overrides(settings.regional_pricing_overrides_json)
    response.headers["Cache-Control"] = "private, max-age=60"
    response.headers["Vary"] = _VARY_GEO_HEADER
    return build_public_catalog(
        country_code=display_country,
        payments_enabled=settings.payments_enabled,
        detected_country_code=geo.country_code,
        geo_source=geo.source,
        geo_detected=geo.detected,
        geo_price_protection_mode=settings.geo_price_protection_mode,
        regional_overrides=overrides,
    )


@router.post("/quote", dependencies=[Depends(check_public_rate_limit)])
async def get_public_quote(
    req: PublicQuoteRequest,
    request: Request,
    response: Response,
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Returns an authoritative server-computed plan, 7-day trial, geo floor & checkout tax quote."""
    _set_no_store(response)
    settings = get_settings()
    trial_eligible = True
    tok = request.cookies.get(USER_SESSION_COOKIE, "") or _extract_bearer(request)
    if tok:
        sess = get_customer_auth_store().get_session(tok)
        if sess is not None:
            trial_eligible = not ops_store.has_used_trial(sess[0].user_id)
    geo = detect_geo_country(
        request.headers,
        trust_geo_headers=settings.trust_geo_headers,
        default_country=settings.default_geo_country,
    )
    overrides = parse_regional_pricing_overrides(settings.regional_pricing_overrides_json)
    return build_public_quote(
        plan_tier=req.plan_tier,
        country_code=req.country_code,
        seats=req.seats,
        billing_cycle=req.billing_cycle,
        platform=req.platform,
        seller_country_code=settings.billing_seller_country,
        customer_tax_id=req.customer_tax_id,
        is_b2b=req.is_b2b,
        detected_country_code=geo.country_code,
        geo_source=geo.source,
        geo_detected=geo.detected,
        geo_price_protection_mode=settings.geo_price_protection_mode,
        regional_overrides=overrides,
        trial_eligible=trial_eligible,
        card_brand=req.card_brand,
    )


@router.post(
    "/auth/register",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_auth_rate_limit)],
)
async def customer_register(
    req: CustomerRegisterRequest,
    request: Request,
    response: Response,
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
) -> Dict[str, Any]:
    _set_no_store(response)
    await verify_captcha_if_required(req.captcha_token, client_ip=get_client_ip(request))
    try:
        raw_token, csrf_token, user = auth_store.register(req)
    except CustomerAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    _set_user_cookie(response, raw_token)
    return {"user": user.model_dump(mode="json"), "csrf_token": csrf_token}


@router.post("/auth/login", dependencies=[Depends(check_auth_rate_limit)])
async def customer_login(
    req: CustomerLoginRequest,
    request: Request,
    response: Response,
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
) -> Dict[str, Any]:
    _set_no_store(response)
    client_ip = get_client_ip(request)
    await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
    try:
        raw_token, csrf_token, user = auth_store.authenticate(
            req.identifier, req.password, client_ip=client_ip
        )
    except CustomerAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    _set_user_cookie(response, raw_token)
    return {"user": user.model_dump(mode="json"), "csrf_token": csrf_token}


@router.post("/auth/device-token", dependencies=[Depends(check_auth_rate_limit)])
async def customer_device_token(
    req: CustomerLoginRequest,
    request: Request,
    response: Response,
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Issues a short-lived Bearer token for downloaded macOS/Windows/CLI CodeClap launchers."""
    _set_no_store(response)
    client_ip = get_client_ip(request)
    await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
    try:
        raw_token, _csrf, user = auth_store.authenticate(
            req.identifier, req.password, client_ip=client_ip
        )
    except CustomerAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return {
        "access_token": raw_token,
        "token_type": "Bearer",
        "expires_in": get_settings().user_session_ttl_seconds,
        "user": user.model_dump(mode="json"),
        "entitlement": _build_entitlement(user, ops_store),
    }


@router.post("/auth/change-password", dependencies=[Depends(check_auth_rate_limit)])
async def customer_change_password(
    req: CustomerChangePasswordRequest,
    request: Request,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Changes (or initially sets for OAuth-only users) the signed-in account password."""
    _set_no_store(response)
    current_tok = _extract_bearer(request) or request.cookies.get(USER_SESSION_COOKIE, "")
    try:
        new_token, new_csrf, updated_user, revoked = auth_store.change_password(
            user.user_id,
            current_password=req.current_password,
            new_password=req.new_password,
            current_raw_token=current_tok,
            client_ip=get_client_ip(request),
        )
    except CustomerAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    _set_user_cookie(response, new_token)
    ops_store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="customer_password_changed",
        target=f"{user.user_id}:revoked_other_sessions={revoked}",
    )
    return {
        "user": updated_user.model_dump(mode="json"),
        "csrf_token": new_csrf,
        "other_sessions_revoked": revoked,
        "message": (
            f"Password updated. {revoked} other active session(s) signed out."
            if revoked
            else "Password updated successfully."
        ),
    }


@router.put("/auth/phone", dependencies=[Depends(check_auth_rate_limit)])
async def customer_update_phone(
    req: CustomerPhoneUpdateRequest,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Adds or updates the signed-in user's unique phone number (email remains immutable)."""
    _set_no_store(response)
    try:
        updated = auth_store.update_phone(user.user_id, req.phone)
    except CustomerAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    ops_store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or updated.phone_masked or user.user_id,
        action="customer_phone_updated",
        target=f"{user.user_id}:{updated.phone_masked or ''}",
    )
    return {
        "user": updated.model_dump(mode="json"),
        "message": "Phone number updated successfully.",
    }


@router.delete("/auth/phone", dependencies=[Depends(check_auth_rate_limit)])
async def customer_remove_phone(
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Removes the signed-in user's phone number, freeing it for use on another account."""
    _set_no_store(response)
    try:
        updated = auth_store.remove_phone(user.user_id)
    except CustomerAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    ops_store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="customer_phone_removed",
        target=user.user_id,
    )
    return {
        "user": updated.model_dump(mode="json"),
        "message": "Phone number removed from your account.",
    }


@router.put("/auth/email", dependencies=[Depends(check_auth_rate_limit)])
async def customer_change_email_forbidden(
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
) -> Dict[str, Any]:
    """Explicitly denies changing an account's email address."""
    del user
    _set_no_store(response)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Account email address cannot be changed.",
    )


@router.get("/auth/providers", dependencies=[Depends(check_public_rate_limit)])
async def customer_oauth_providers(response: Response) -> Dict[str, Any]:
    _set_no_store(response)
    return {"providers": list_provider_status(get_settings())}


def _oauth_redirect_error(
    *, error_code: str, provider: str = "", mode: str = "login"
) -> RedirectResponse:
    safe_mode = mode if mode in ("login", "signup") else "login"
    safe_provider = provider if provider in OAUTH_PROVIDERS else ""
    params: Dict[str, str] = {"auth_error": error_code, "auth_mode": safe_mode}
    if safe_provider:
        params["provider"] = safe_provider
    resp = RedirectResponse(url=f"/site?{urlencode(params)}", status_code=status.HTTP_303_SEE_OTHER)
    resp.headers["Cache-Control"] = "no-store"
    resp.delete_cookie(key=OAUTH_BIND_COOKIE, path="/api/v1/public/auth/oauth")
    return resp


def _set_oauth_bind_cookie(response: Response, *, bind_token: str, provider: str) -> None:
    cfg = get_settings()
    if provider == "apple":
        # Apple uses cross-site form_post; SameSite=None requires Secure.
        response.set_cookie(
            key=OAUTH_BIND_COOKIE,
            value=bind_token,
            max_age=OAUTH_FLOW_TTL_SECONDS,
            httponly=True,
            samesite="none",
            secure=True,
            path="/api/v1/public/auth/oauth",
        )
    else:
        response.set_cookie(
            key=OAUTH_BIND_COOKIE,
            value=bind_token,
            max_age=OAUTH_FLOW_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=cfg.is_production,
            path="/api/v1/public/auth/oauth",
        )


def _complete_oauth_redirect(*, provider: str, raw_token: str) -> RedirectResponse:
    resp = RedirectResponse(
        url=f"/site?{urlencode({'auth_ok': provider})}", status_code=status.HTTP_303_SEE_OTHER
    )
    resp.headers["Cache-Control"] = "no-store"
    resp.delete_cookie(key=OAUTH_BIND_COOKIE, path="/api/v1/public/auth/oauth")
    _set_user_cookie(resp, raw_token)
    return resp


async def _handle_oauth_callback(
    *,
    provider: str,
    code: Optional[str],
    state: Optional[str],
    oauth_error: Optional[str],
    request: Request,
    auth_store: CustomerAuthStore,
    flow_store: OAuthFlowStore,
    apple_user_json: Optional[str] = None,
) -> RedirectResponse:
    settings = get_settings()
    if not state:
        return _oauth_redirect_error(error_code="invalid_state", provider=provider)
    bind_cookie = request.cookies.get(OAUTH_BIND_COOKIE)
    require_bind = provider != "apple" or settings.is_production or bool(bind_cookie)
    try:
        flow = flow_store.consume(
            provider=provider,
            state=state,
            bind_cookie=bind_cookie,
            require_bind_cookie=require_bind,
        )
    except OAuthError as exc:
        return _oauth_redirect_error(error_code=exc.error_code, provider=provider)

    if oauth_error:
        return _oauth_redirect_error(error_code="oauth_denied", provider=provider, mode=flow.mode)
    if not code:
        return _oauth_redirect_error(error_code="oauth_failed", provider=provider, mode=flow.mode)
    try:
        identity = await exchange_code_for_identity(
            provider,
            code=code,
            code_verifier=flow.pkce_verifier,
            expected_nonce=flow.nonce,
            settings=settings,
            apple_user_json=apple_user_json,
        )
        raw_token, _csrf, _user = auth_store.oauth_authenticate(identity, mode=flow.mode)
    except OAuthError as exc:
        logger.warning("OAuth callback rejected provider=%s code=%s", provider, exc.error_code)
        return _oauth_redirect_error(error_code=exc.error_code, provider=provider, mode=flow.mode)
    except CustomerAuthError as exc:
        err_code = exc.code or "oauth_failed"
        logger.info("OAuth auth refused provider=%s mode=%s code=%s", provider, flow.mode, err_code)
        return _oauth_redirect_error(error_code=err_code, provider=provider, mode=flow.mode)
    return _complete_oauth_redirect(provider=provider, raw_token=raw_token)


@router.get("/auth/oauth/{provider}/start", dependencies=[Depends(check_auth_rate_limit)])
async def customer_oauth_start(
    provider: str,
    mode: str = Query(default="login", pattern=r"^(login|signup)$"),
    flow_store: OAuthFlowStore = Depends(get_oauth_flow_store),
) -> Response:
    prov = provider.strip().lower()
    if prov not in OAUTH_PROVIDERS:
        raise HTTPException(status_code=404, detail="Unsupported OAuth provider.")
    settings = get_settings()
    if not is_provider_configured(prov, settings):
        return _oauth_redirect_error(error_code="provider_not_configured", provider=prov, mode=mode)
    try:
        state, bind_token, challenge, nonce = flow_store.create(provider=prov, mode=mode)
        auth_url = build_authorization_url(
            prov,
            state=state,
            code_challenge=challenge,
            nonce=nonce,
            settings=settings,
        )
    except OAuthError as exc:
        return _oauth_redirect_error(error_code=exc.error_code, provider=prov, mode=mode)
    resp = RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)
    resp.headers["Cache-Control"] = "no-store"
    _set_oauth_bind_cookie(resp, bind_token=bind_token, provider=prov)
    return resp


@router.get("/auth/oauth/{provider}/callback", dependencies=[Depends(check_auth_rate_limit)])
async def customer_oauth_callback_get(
    provider: str,
    request: Request,
    code: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    flow_store: OAuthFlowStore = Depends(get_oauth_flow_store),
) -> RedirectResponse:
    prov = provider.strip().lower()
    if prov not in ("github", "google"):
        return _oauth_redirect_error(error_code="oauth_failed", provider=prov)
    return await _handle_oauth_callback(
        provider=prov,
        code=code,
        state=state,
        oauth_error=error,
        request=request,
        auth_store=auth_store,
        flow_store=flow_store,
    )


@router.post("/auth/oauth/apple/callback", dependencies=[Depends(check_auth_rate_limit)])
async def customer_oauth_callback_apple(
    request: Request,
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    flow_store: OAuthFlowStore = Depends(get_oauth_flow_store),
) -> RedirectResponse:
    form = await request.form()
    code_raw = form.get("code")
    state_raw = form.get("state")
    err_raw = form.get("error")
    user_raw = form.get("user")
    return await _handle_oauth_callback(
        provider="apple",
        code=code_raw if isinstance(code_raw, str) else None,
        state=state_raw if isinstance(state_raw, str) else None,
        oauth_error=err_raw if isinstance(err_raw, str) else None,
        request=request,
        auth_store=auth_store,
        flow_store=flow_store,
        apple_user_json=user_raw if isinstance(user_raw, str) else None,
    )


@router.post("/auth/logout", dependencies=[Depends(check_public_rate_limit)])
async def customer_logout(
    request: Request,
    response: Response,
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
) -> Dict[str, str]:
    _set_no_store(response)
    tok = request.cookies.get(USER_SESSION_COOKIE, "") or _extract_bearer(request)
    if tok:
        auth_store.revoke_session(tok)
    response.delete_cookie(key=USER_SESSION_COOKIE, path="/")
    return {"status": "signed_out"}


@router.get("/auth/me", dependencies=[Depends(check_public_rate_limit)])
async def customer_me(
    request: Request,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    _set_no_store(response)
    tok = request.cookies.get(USER_SESSION_COOKIE, "") or _extract_bearer(request)
    sess = auth_store.get_session(tok)
    csrf = sess[1] if sess else None
    return {
        "user": user.model_dump(mode="json"),
        "csrf_token": csrf,
        "entitlement": _build_entitlement(user, ops_store),
    }


@router.get("/account/entitlement", dependencies=[Depends(check_public_rate_limit)])
async def account_entitlement(
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    ops_store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    _set_no_store(response)
    return _build_entitlement(user, ops_store)


@router.post(
    "/subscribe",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_public_rate_limit)],
)
async def submit_public_subscription(
    req: PublicSubscribeRequest,
    request: Request,
    response: Response,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    user: CustomerPublic = Depends(require_customer_user),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> Dict[str, Any]:
    """Creates a PCI-safe subscription owned by the signed-in customer, synced to /admin."""
    _set_no_store(response)
    effective_org_id = (
        (req.org_id or f"ind-{user.user_id}")
        if req.plan_tier == "individual"
        else (req.org_id or "")
    )
    effective_org_name = (
        (req.org_name or "Individual Plan")
        if req.plan_tier == "individual"
        else (req.org_name or "")
    )
    safe_idem: Optional[str] = None
    if idempotency_key:
        cand = idempotency_key.strip()
        if _IDEM_KEY_SAFE_RE.fullmatch(cand):
            safe_idem = f"{user.user_id}:{effective_org_id}:{cand}"
            with _idem_lock:
                cached = _idem_results.get(safe_idem)
                if cached is not None:
                    response.status_code = status.HTTP_200_OK
                    return dict(cached, duplicate=True)

    settings = get_settings()
    geo = detect_geo_country(
        request.headers,
        trust_geo_headers=settings.trust_geo_headers,
        default_country=settings.default_geo_country,
    )
    overrides = parse_regional_pricing_overrides(settings.regional_pricing_overrides_json)
    trial_eligible = not store.has_used_trial(user.user_id)
    quote = build_public_quote(
        plan_tier=req.plan_tier,
        country_code=req.country_code,
        seats=req.seats,
        billing_cycle=req.billing_cycle,
        platform=req.platform,
        seller_country_code=settings.billing_seller_country,
        customer_tax_id=req.customer_tax_id,
        is_b2b=req.is_b2b,
        detected_country_code=geo.country_code,
        geo_source=geo.source,
        geo_detected=geo.detected,
        geo_price_protection_mode=settings.geo_price_protection_mode,
        regional_overrides=overrides,
        trial_eligible=trial_eligible,
        card_brand=req.card_brand,
    )
    masked_email = _mask_email(req.contact_email)
    if (
        settings.geo_price_protection_mode == "strict_match"
        and geo.detected
        and quote["geo_mismatch"]
    ):
        store.record_audit(
            actor_user_id=user.user_id,
            actor_email=masked_email,
            action="website_geo_mismatch_blocked",
            target=(
                f"{effective_org_id}:{req.plan_tier}:geo={geo.country_code}:"
                f"billing={quote['country_code']}:floor={quote['price_floor_applied']}"
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Selected billing country ({quote['country_code']}) does not match your "
                f"detected location ({geo.country_code})."
            ),
        )

    now_utc = datetime.now(timezone.utc)
    eff_trial_days = TRIAL_DAYS if trial_eligible else 0
    trial_start_at = now_utc if eff_trial_days > 0 else None
    trial_ends_at = (now_utc + timedelta(days=eff_trial_days)) if eff_trial_days > 0 else None
    first_charge_at = (
        trial_ends_at + timedelta(hours=TRIAL_DUNNING_RETRY_OFFSETS_HOURS[0])
        if trial_ends_at
        else None
    )
    # Strict fail-closed policy: NEVER unlock CodeClap until the payment gateway confirms payment.
    sub_status = SubscriptionStatus.PENDING_PAYMENT
    pay_status = PaymentStatus.PENDING
    provider = "stripe" if settings.payments_enabled else "manual"
    period_days = 365 if req.billing_cycle == "annual" else 30
    brand_label = CARD_BRAND_LABELS.get(req.card_brand, req.card_brand.title())
    if req.card_brand == "upi":
        payment_label = req.masked_payment_method or "UPI AutoPay (awaiting gateway confirmation)"
    else:
        card_suffix = f" •••• {req.card_last4}" if req.card_last4 else ""
        payment_label = req.masked_payment_method or (
            f"{brand_label}{card_suffix} (awaiting confirmation)"
        )
    monthly_equiv_subtotal = (
        round(quote["subtotal_minor"] / 12)
        if req.billing_cycle == "annual"
        else quote["subtotal_minor"]
    )

    sub_rec = store.create_subscription(
        SubscriptionCreateRequest(
            org_id=effective_org_id,
            org_name=effective_org_name,
            plan_tier=req.plan_tier,
            status=sub_status,
            country_code=quote["country_code"],
            monthly_amount_cents=monthly_equiv_subtotal,
            currency=quote["currency"],
            customer_tax_id=req.customer_tax_id,
            is_b2b=req.is_b2b,
            seats=quote["seats"],
            provider=provider,
            platform=req.platform,
            billing_cycle=req.billing_cycle,
            owner_user_id=user.user_id,
            masked_payment_method=payment_label[:64],
            card_brand=req.card_brand,
            card_last4=req.card_last4,
            trial_days=eff_trial_days,
            trial_start_at=trial_start_at,
            trial_ends_at=trial_ends_at,
            next_charge_at=first_charge_at,
            auto_renew=True,
            current_period_end=(
                trial_ends_at if trial_ends_at else now_utc + timedelta(days=period_days)
            ),
        ),
        seller_country_code=settings.billing_seller_country,
        contact_email=req.contact_email,
    )

    pay_rec, _ = store.record_payment(
        PaymentCreateRequest(
            subscription_id=sub_rec.subscription_id,
            org_id=effective_org_id,
            country_code=quote["country_code"],
            amount_cents=quote["subtotal_minor"],
            currency=quote["currency"],
            customer_tax_id=req.customer_tax_id,
            is_b2b=req.is_b2b,
            status=pay_status,
            provider=provider,
            external_event_id=f"web-{safe_idem}" if safe_idem else None,
            masked_payment_method=payment_label[:64],
        ),
        seller_country_code=settings.billing_seller_country,
    )

    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=masked_email,
        action="website_subscription_requested",
        target=(
            f"{sub_rec.subscription_id}:{effective_org_id}:{req.plan_tier}:{req.platform}:"
            f"{quote['billing_cycle']}:{quote['country_code']}:{quote['currency']}:"
            f"{quote['total_minor']}:trial={eff_trial_days}d:card={req.card_brand}:"
            f"status=pending_payment:geo={quote['detected_country_code']}:"
            f"pricing={quote['pricing_country_code']}:floor={quote['price_floor_applied']}"
        ),
    )
    await alerts.evaluate_all(store=store)

    download_ready = False
    platform_meta = PLATFORM_CATALOG[req.platform]
    confirmation: Dict[str, Any] = {
        "duplicate": False,
        "subscription_id": sub_rec.subscription_id,
        "payment_id": pay_rec.payment_id,
        "subscription_status": sub_rec.status.value,
        "payment_status": pay_rec.status.value,
        "payment_confirmed": False,
        "confirmation_required": True,
        "download_ready": download_ready,
        "allowed_downloads": [],
        "message": (
            "Your subscription is awaiting payment gateway confirmation. Complete CodeClap "
            "code reviewer access and downloads unlock immediately once payment is confirmed, "
            "and a confirmation email will be sent."
        ),
        "trial_days": eff_trial_days,
        "trial_eligible": trial_eligible,
        "trial_ends_at": trial_ends_at.isoformat() if trial_ends_at else None,
        "due_today_minor": quote["due_today_minor"],
        "first_charge_minor": quote["first_charge_minor"],
        "first_charge_at": quote["first_charge_at"],
        "card_brand": req.card_brand,
        "card_brand_label": brand_label,
        "card_last4": req.card_last4,
        "auto_renew": True,
        "trial_disclosure": quote["trial_disclosure"],
        "mode": (
            "awaiting_gateway_confirmation"
            if settings.payments_enabled
            else "invoice_pending_gateway_confirmation"
        ),
        "org_id": sub_rec.org_id,
        "plan_tier": quote["plan_tier"],
        "plan_name": quote["plan_name"],
        "platform": req.platform,
        "platform_name": platform_meta["name"],
        "billing_cycle": quote["billing_cycle"],
        "seats": quote["seats"],
        "max_member_users": quote["max_member_users"],
        "country_code": quote["country_code"],
        "billing_country_code": quote["billing_country_code"],
        "detected_country_code": quote["detected_country_code"],
        "geo_source": quote["geo_source"],
        "geo_detected": quote["geo_detected"],
        "pricing_country_code": quote["pricing_country_code"],
        "price_floor_applied": quote["price_floor_applied"],
        "geo_mismatch": quote["geo_mismatch"],
        "geo_price_note": quote["geo_price_note"],
        "currency": quote["currency"],
        "minor_unit_exponent": quote["minor_unit_exponent"],
        "subtotal_minor": quote["subtotal_minor"],
        "tax_name": quote["tax_name"],
        "tax_rate_pct": quote["effective_tax_rate_pct"],
        "tax_amount_minor": quote["tax_amount_minor"],
        "total_minor": quote["total_minor"],
        "reverse_charge_applied": quote["reverse_charge_applied"],
        "install_command": platform_meta["install_command"],
        "launch_command": platform_meta["launch_command"],
        "tax_disclaimer": quote["tax_disclaimer"],
        "fx_disclaimer": quote["fx_disclaimer"],
        "geo_disclaimer": quote["geo_disclaimer"],
    }
    if safe_idem:
        with _idem_lock:
            if len(_idem_results) >= _MAX_IDEM_KEYS:
                _idem_results.clear()
            _idem_results[safe_idem] = confirmation
    return confirmation


@router.post(
    "/subscriptions/{subscription_id}/cancel",
    dependencies=[Depends(check_public_rate_limit)],
)
async def cancel_my_subscription(
    subscription_id: str,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Self-serve owner-scoped cancellation (non-refundable for charged periods; access runs until period end)."""
    _set_no_store(response)
    updated = store.cancel_subscription(subscription_id, owner_user_id=user.user_id)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subscription not found for this account.",
        )
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="website_subscription_canceled",
        target=(
            f"{subscription_id}:{updated.status.value}:auto_renew={updated.auto_renew}:" "refund=0"
        ),
    )
    access_until = (
        updated.current_period_end.isoformat()
        if (updated.status == SubscriptionStatus.ACTIVE and updated.current_period_end)
        else None
    )
    if updated.status == SubscriptionStatus.ACTIVE and access_until:
        msg = (
            "Subscription canceled. Payments for charged billing periods are non-refundable "
            f"(except where required by applicable law). Full access continues until {access_until[:10]}."
        )
    elif updated.status == SubscriptionStatus.CANCELED:
        msg = "Subscription canceled — no automatic charge will occur."
    else:
        msg = "Subscription has already ended."
    return {
        "subscription_id": updated.subscription_id,
        "status": updated.status.value,
        "auto_renew": updated.auto_renew,
        "cancel_at_period_end": updated.cancel_at_period_end,
        "canceled_at": updated.canceled_at.isoformat() if updated.canceled_at else None,
        "access_until": access_until,
        "refund_amount_minor": 0,
        "non_refundable": True,
        "message": msg,
    }


@router.get(
    "/subscriptions/{subscription_id}/members",
    dependencies=[Depends(check_public_rate_limit)],
)
async def list_business_subscription_members(
    subscription_id: str,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Lists users added under a Business subscription (strictly admin/owner-only)."""
    _set_no_store(response)
    try:
        sub, members = store.list_subscription_members(subscription_id, owner_user_id=user.user_id)
    except SubscriptionMemberError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return {
        "subscription_id": sub.subscription_id,
        "plan_tier": sub.plan_tier,
        "max_member_users": sub.max_member_users,
        "members_count": len(members),
        "members": [m.model_dump(mode="json") for m in members],
    }


@router.post(
    "/subscriptions/{subscription_id}/members",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_public_rate_limit)],
)
async def add_business_subscription_member(
    subscription_id: str,
    req: SubscriptionMemberCreateRequest,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Adds a user email under a Business subscription (capped at 10 total users incl. admin)."""
    _set_no_store(response)
    try:
        member, max_users, count = store.add_subscription_member(
            subscription_id,
            owner_user_id=user.user_id,
            owner_email=user.email,
            email=req.email,
            display_name=req.display_name,
        )
    except SubscriptionMemberError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="business_member_added",
        target=f"{subscription_id}:{member.member_id}:{_mask_email(member.email)}:{count}/{max_users}",
    )
    return {
        "member": member.model_dump(mode="json"),
        "max_member_users": max_users,
        "members_count": count,
    }


@router.delete(
    "/subscriptions/{subscription_id}/members/{member_id}",
    dependencies=[Depends(check_public_rate_limit)],
)
async def remove_business_subscription_member(
    subscription_id: str,
    member_id: str,
    response: Response,
    user: CustomerPublic = Depends(require_customer_user),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Removes a user from a Business subscription immediately revoking their download access."""
    _set_no_store(response)
    try:
        removed, max_users, count = store.remove_subscription_member(
            subscription_id, member_id, owner_user_id=user.user_id
        )
    except SubscriptionMemberError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="business_member_removed",
        target=f"{subscription_id}:{removed.member_id}:{_mask_email(removed.email)}:{count}/{max_users}",
    )
    return {
        "removed_member_id": removed.member_id,
        "max_member_users": max_users,
        "members_count": count,
    }


@router.get("/downloads/{platform}", dependencies=[Depends(check_public_rate_limit)])
async def download_platform_software(
    platform: str,
    user: CustomerPublic = Depends(require_customer_user),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> Response:
    """Serves OS-specific bootstrap ZIP to subscribed owners or active Business team members."""
    plat = platform.strip().lower()
    if plat not in ("macos", "windows"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Platform must be 'macos' or 'windows'.",
        )

    mine = [s for s in store.list_subscriptions() if s.owner_user_id == user.user_id]
    entitled = [s for s in mine if _is_entitled_sub(s)]
    if not entitled:
        member_email = _eligible_member_email(user)
        if member_email:
            entitled = store.list_member_subscriptions(member_email)
    if not entitled:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="An active subscription or 7-day free trial is required to download CodeClap.",
        )

    matching = entitled[0]
    zip_bytes, filename, sha256_hex = build_platform_package(
        platform=plat,
        app_version=get_settings().app_version,
        subscription_id=matching.subscription_id,
        plan_tier=matching.plan_tier,
    )
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email or user.phone_masked or user.user_id,
        action="software_downloaded",
        target=f"{matching.subscription_id}:{plat}:{sha256_hex[:12]}",
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-SHA256": sha256_hex,
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
        },
    )
