"""Public Website Microservice — isolated React SPA (`apps/website`), customer auth & downloads.

Owns zero admin code, zero admin secrets, zero database credentials, and zero LLM credentials.
Requires signed-in customer session (`cs_user_session`) before subscribing or downloading software.
"""

import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from starlette.staticfiles import StaticFiles

from app.admin.captcha import verify_captcha_if_required
from app.admin.downloads import build_platform_package
from app.admin.geo import (
    INTERNAL_GEO_COUNTRY_HEADER,
    INTERNAL_GEO_SOURCE_HEADER,
    detect_geo_country,
)
from app.admin.models import SubscriptionMemberCreateRequest
from app.admin.oauth import (
    OAUTH_PROVIDERS,
    OAuthError,
    OAuthFlowStore,
    build_authorization_url,
    get_oauth_flow_store,
    is_provider_configured,
    list_provider_status,
)
from app.admin.user_auth import (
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
from app.api.v1.public_site import (
    _VARY_GEO_HEADER,
    PublicQuoteRequest,
    PublicSubscribeRequest,
    _extract_bearer,
    _handle_oauth_callback,
    _oauth_redirect_error,
    _set_oauth_bind_cookie,
    _set_user_cookie,
    require_customer_user,
)
from app.core.config import get_settings
from app.core.pricing import TRIAL_DAYS
from app.core.rate_limiter import check_auth_rate_limit, check_public_rate_limit, get_client_ip
from app.microservices import (
    CircuitOpenError,
    ServiceCallError,
    ServiceRegistry,
    ServiceTimeoutError,
    create_service_app,
)

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
_INDEX_HTML = os.path.join(_STATIC_DIR, "index.html")


def _require_client(reg: ServiceRegistry, name: str):
    client = reg.get(name)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Downstream service '{name}' is not configured.",
        )
    return client


def _is_raw_sub_entitled(sub: Dict[str, Any]) -> bool:
    if not sub.get("payment_confirmed"):
        return False
    st = str(sub.get("status") or "")
    if st == "pending_payment":
        return False
    now = datetime.now(timezone.utc)
    if st == "active":
        end_raw = sub.get("current_period_end")
        if not end_raw:
            return True
        try:
            end_dt = datetime.fromisoformat(str(end_raw).replace("Z", "+00:00"))
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
            return end_dt > now
        except ValueError:
            return False
    if st == "trialing" and int(sub.get("trial_days") or 0) > 0:
        end_raw = sub.get("trial_ends_at")
        if not end_raw:
            return True
        try:
            end_dt = datetime.fromisoformat(str(end_raw).replace("Z", "+00:00"))
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
            return end_dt > now
        except ValueError:
            return False
    return False


async def _fetch_entitlement(
    reg: ServiceRegistry,
    user_id: str,
    *,
    user_email: Optional[str] = None,
    email_verified: bool = False,
) -> Dict[str, Any]:
    billing = _require_client(reg, "billing-tax")
    resp = await billing.get_json("/internal/v1/subscriptions", params={"owner_user_id": user_id})
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    mine: List[Dict[str, Any]] = [s for s in resp.json() if s.get("owner_user_id") == user_id]
    mine_ids = {s.get("subscription_id") for s in mine}
    active = [s for s in mine if _is_raw_sub_entitled(s)]

    shared: List[Dict[str, Any]] = []
    allow_shared_email = bool(user_email) and (not get_settings().is_production or email_verified)
    if allow_shared_email and user_email:
        mresp = await billing.get_json(
            "/internal/v1/subscriptions", params={"member_email": user_email.strip().lower()}
        )
        if mresp.status_code == 200:
            shared = [
                s
                for s in mresp.json()
                if s.get("subscription_id") not in mine_ids and _is_raw_sub_entitled(s)
            ]

    used_trial = any(
        int(s.get("trial_days") or 0) > 0 or bool(s.get("trial_start_at")) for s in mine
    )
    allowed_set = set()
    for sub in active + shared:
        allowed_set.update(allowed_download_platforms(str(sub.get("platform") or "web")))

    subs_out: List[Dict[str, Any]] = [
        {
            "subscription_id": s.get("subscription_id"),
            "org_id": s.get("org_id"),
            "org_name": s.get("org_name"),
            "plan_tier": s.get("plan_tier"),
            "platform": s.get("platform"),
            "billing_cycle": s.get("billing_cycle"),
            "status": s.get("status"),
            "access_role": "admin" if s.get("plan_tier") == "business" else "owner",
            "country_code": s.get("country_code"),
            "currency": s.get("currency"),
            "minor_unit_exponent": s.get("minor_unit_exponent", 2),
            "total_with_tax_minor": s.get("total_with_tax_minor", 0),
            "seats": s.get("seats", 1),
            "max_member_users": s.get("max_member_users", 0),
            "members_count": s.get("members_count", 0),
            "card_brand": s.get("card_brand"),
            "card_last4": s.get("card_last4"),
            "trial_days": s.get("trial_days", 0),
            "trial_ends_at": s.get("trial_ends_at"),
            "current_period_end": s.get("current_period_end"),
            "next_charge_at": s.get("next_charge_at"),
            "payment_attempts": s.get("payment_attempts", 0),
            "max_payment_attempts": s.get("max_payment_attempts", 3),
            "canceled_at": s.get("canceled_at"),
            "cancellation_reason": s.get("cancellation_reason"),
            "auto_renew": s.get("auto_renew", True),
            "cancel_at_period_end": s.get("cancel_at_period_end", False),
            "payment_confirmed": bool(s.get("payment_confirmed", False)),
            "payment_confirmed_at": s.get("payment_confirmed_at"),
            "confirmation_email_sent_at": s.get("confirmation_email_sent_at"),
            "allowed_downloads": (
                allowed_download_platforms(str(s.get("platform") or "web"))
                if _is_raw_sub_entitled(s)
                else []
            ),
        }
        for s in mine
    ]
    subs_out.extend(
        {
            "subscription_id": s.get("subscription_id"),
            "org_id": s.get("org_id"),
            "org_name": s.get("org_name"),
            "plan_tier": s.get("plan_tier"),
            "platform": s.get("platform"),
            "billing_cycle": s.get("billing_cycle"),
            "status": s.get("status"),
            "access_role": "member",
            "country_code": s.get("country_code"),
            "currency": s.get("currency"),
            "minor_unit_exponent": s.get("minor_unit_exponent", 2),
            "total_with_tax_minor": 0,
            "seats": s.get("seats", 1),
            "max_member_users": 0,
            "members_count": 0,
            "card_brand": None,
            "card_last4": None,
            "trial_days": s.get("trial_days", 0),
            "trial_ends_at": s.get("trial_ends_at"),
            "next_charge_at": None,
            "payment_attempts": 0,
            "max_payment_attempts": 0,
            "cancellation_reason": None,
            "auto_renew": False,
            "cancel_at_period_end": False,
            "allowed_downloads": allowed_download_platforms(str(s.get("platform") or "web")),
        }
        for s in shared
    )
    entitled_all = active + shared
    if entitled_all:
        primary = entitled_all[0]
        p_st = str(primary.get("status") or "")
        p_end_raw = (
            primary.get("trial_ends_at")
            if p_st == "trialing"
            else primary.get("current_period_end")
        )
        access_code = "ACTIVE"
        ended_at: Optional[str] = None
        access_until: Optional[str] = str(p_end_raw) if p_end_raw else None
        if primary.get("cancel_at_period_end") and p_st == "active":
            date_lbl = str(p_end_raw)[:10] if p_end_raw else "the end of the current period"
            notif_msg: Optional[str] = (
                "Subscription canceled — charged billing periods are non-refundable "
                "(except where required by law). Full access continues until "
                f"{date_lbl}. Resubscribe anytime to avoid interruption."
            )
            notif_sev = "warning"
        else:
            notif_msg = None
            notif_sev = "none"
    elif mine:
        pending = next(
            (
                s
                for s in mine
                if str(s.get("status") or "") == "pending_payment"
                or (
                    not s.get("payment_confirmed")
                    and str(s.get("status") or "") in ("active", "trialing")
                )
            ),
            None,
        )
        if pending is not None:
            access_code = "PAYMENT_PENDING"
            ended_at = None
            access_until = None
            notif_msg = (
                "Waiting for payment gateway confirmation. Complete CodeClap code reviewer "
                "access and software downloads will unlock immediately once your payment is "
                "confirmed, and we will send you a confirmation email."
            )
            notif_sev = "warning"
        else:
            latest = mine[0]
            l_end = (
                latest.get("current_period_end")
                or latest.get("trial_ends_at")
                or latest.get("canceled_at")
            )
            access_code = "SUBSCRIPTION_EXPIRED"
            ended_at = str(l_end) if l_end else None
            access_until = None
            date_lbl = str(l_end)[:10] if l_end else ""
            notif_msg = (
                f"Your CodeClap subscription ended on {date_lbl}. "
                "Subscribe again to continue using CodeClap services."
                if date_lbl
                else "Your CodeClap subscription has ended. Subscribe again to continue using CodeClap services."
            )
            notif_sev = "error"
    else:
        access_code = "SUBSCRIPTION_REQUIRED"
        ended_at = None
        access_until = None
        notif_msg = (
            "An active CodeClap subscription is required to use CodeClap services. "
            "Start your 7-day free trial or subscribe to continue."
        )
        notif_sev = "warning"

    return {
        "has_active_subscription": bool(active or shared),
        "access_code": access_code,
        "subscription_ended": access_code == "SUBSCRIPTION_EXPIRED",
        "ended_at": ended_at,
        "access_until": access_until,
        "notification_message": notif_msg,
        "notification_severity": notif_sev,
        "trial_eligible": not used_trial,
        "trial_days": TRIAL_DAYS,
        "allowed_platforms": sorted(allowed_set),
        "subscriptions": subs_out,
        "_active_raw": active + shared,
    }


def create_app(*, registry: Optional[ServiceRegistry] = None) -> FastAPI:
    reg = registry or ServiceRegistry()
    site_app = create_service_app(
        "public-site",
        title="CodeClap — Public Website, Auth & Pricing Microservice",
        registry=reg,
    )

    if os.path.exists(_STATIC_DIR):
        site_app.mount("/static/website", StaticFiles(directory=_STATIC_DIR), name="website-static")

    @site_app.get("/", include_in_schema=False)
    @site_app.get("/site", include_in_schema=False)
    @site_app.get("/pricing", include_in_schema=False)
    async def serve_website():
        if os.path.exists(_INDEX_HTML):
            return FileResponse(_INDEX_HTML, media_type="text/html")
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Website bundle not found"},
        )

    def _geo_headers(request: Request) -> tuple:
        settings = get_settings()
        geo = detect_geo_country(
            request.headers,
            trust_geo_headers=settings.trust_geo_headers,
            default_country=settings.default_geo_country,
        )
        return geo, {
            INTERNAL_GEO_COUNTRY_HEADER: geo.country_code,
            INTERNAL_GEO_SOURCE_HEADER: geo.source,
        }

    @site_app.get("/api/v1/public/geo", dependencies=[Depends(check_public_rate_limit)])
    async def public_geo(request: Request, response: Response) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        geo, _ = _geo_headers(request)
        return geo.to_dict(price_protection_mode=get_settings().geo_price_protection_mode)

    @site_app.get("/api/v1/public/catalog", dependencies=[Depends(check_public_rate_limit)])
    async def public_catalog(
        request: Request,
        response: Response,
        country: Optional[str] = Query(default=None, min_length=2, max_length=2),
    ) -> Dict[str, Any]:
        client = _require_client(reg, "billing-tax")
        geo, g_headers = _geo_headers(request)
        display_country = country if country else geo.country_code
        try:
            upstream = await client.get_json(
                "/internal/v1/catalog",
                params={"country": display_country},
                headers=g_headers,
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "private, max-age=60"
        response.headers["Vary"] = _VARY_GEO_HEADER
        return upstream.json()

    @site_app.post("/api/v1/public/quote", dependencies=[Depends(check_public_rate_limit)])
    async def public_quote(
        req: PublicQuoteRequest, request: Request, response: Response
    ) -> Dict[str, Any]:
        client = _require_client(reg, "billing-tax")
        _, g_headers = _geo_headers(request)
        try:
            upstream = await client.post_json(
                "/internal/v1/quote",
                req.model_dump(mode="json"),
                headers=g_headers,
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "no-store"
        return upstream.json()

    @site_app.post(
        "/api/v1/public/auth/register",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def register(
        req: CustomerRegisterRequest,
        request: Request,
        response: Response,
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        await verify_captcha_if_required(req.captcha_token, client_ip=get_client_ip(request))
        try:
            tok, csrf, user = auth_store.register(req)
        except CustomerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        _set_user_cookie(response, tok)
        return {"user": user.model_dump(mode="json"), "csrf_token": csrf}

    @site_app.post("/api/v1/public/auth/login", dependencies=[Depends(check_auth_rate_limit)])
    async def login(
        req: CustomerLoginRequest,
        request: Request,
        response: Response,
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        client_ip = get_client_ip(request)
        await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
        try:
            tok, csrf, user = auth_store.authenticate(
                req.identifier, req.password, client_ip=client_ip
            )
        except CustomerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        _set_user_cookie(response, tok)
        return {"user": user.model_dump(mode="json"), "csrf_token": csrf}

    @site_app.post(
        "/api/v1/public/auth/device-token",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def device_token(
        req: CustomerLoginRequest,
        request: Request,
        response: Response,
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        client_ip = get_client_ip(request)
        await verify_captcha_if_required(req.captcha_token, client_ip=client_ip)
        try:
            tok, _csrf, user = auth_store.authenticate(
                req.identifier, req.password, client_ip=client_ip
            )
        except CustomerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        ent = await _fetch_entitlement(
            reg, user.user_id, user_email=user.email, email_verified=user.email_verified
        )
        ent.pop("_active_raw", None)
        return {
            "access_token": tok,
            "token_type": "Bearer",
            "expires_in": get_settings().user_session_ttl_seconds,
            "user": user.model_dump(mode="json"),
            "entitlement": ent,
        }

    @site_app.post(
        "/api/v1/public/auth/change-password",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def change_password(
        req: CustomerChangePasswordRequest,
        request: Request,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        current_tok = _extract_bearer(request) or request.cookies.get(USER_SESSION_COOKIE, "")
        try:
            new_tok, new_csrf, updated_user, revoked = auth_store.change_password(
                user.user_id,
                current_password=req.current_password,
                new_password=req.new_password,
                current_raw_token=current_tok,
                client_ip=get_client_ip(request),
            )
        except CustomerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        _set_user_cookie(response, new_tok)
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

    @site_app.put(
        "/api/v1/public/auth/phone",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def update_phone(
        req: CustomerPhoneUpdateRequest,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        try:
            updated = auth_store.update_phone(user.user_id, req.phone)
        except CustomerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return {
            "user": updated.model_dump(mode="json"),
            "message": "Phone number updated successfully.",
        }

    @site_app.delete(
        "/api/v1/public/auth/phone",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def remove_phone(
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        try:
            updated = auth_store.remove_phone(user.user_id)
        except CustomerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return {
            "user": updated.model_dump(mode="json"),
            "message": "Phone number removed from your account.",
        }

    @site_app.put(
        "/api/v1/public/auth/email",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def change_email_forbidden(
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        del user
        response.headers["Cache-Control"] = "no-store"
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account email address cannot be changed.",
        )

    @site_app.get("/api/v1/public/auth/providers", dependencies=[Depends(check_public_rate_limit)])
    async def oauth_providers(response: Response) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return {"providers": list_provider_status(get_settings())}

    @site_app.get(
        "/api/v1/public/auth/oauth/{provider}/start",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def oauth_start(
        provider: str,
        mode: str = Query(default="login", pattern=r"^(login|signup)$"),
        flow_store: OAuthFlowStore = Depends(get_oauth_flow_store),
    ) -> Response:
        prov = provider.strip().lower()
        if prov not in OAUTH_PROVIDERS:
            raise HTTPException(status_code=404, detail="Unsupported OAuth provider.")
        settings = get_settings()
        if not is_provider_configured(prov, settings):
            return _oauth_redirect_error(
                error_code="provider_not_configured", provider=prov, mode=mode
            )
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

    @site_app.get(
        "/api/v1/public/auth/oauth/{provider}/callback",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def oauth_callback_get(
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

    @site_app.post(
        "/api/v1/public/auth/oauth/apple/callback",
        dependencies=[Depends(check_auth_rate_limit)],
    )
    async def oauth_callback_apple(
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

    @site_app.post("/api/v1/public/auth/logout", dependencies=[Depends(check_public_rate_limit)])
    async def logout(
        request: Request,
        response: Response,
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, str]:
        response.headers["Cache-Control"] = "no-store"
        tok = request.cookies.get(USER_SESSION_COOKIE, "") or _extract_bearer(request)
        if tok:
            auth_store.revoke_session(tok)
        response.delete_cookie(key=USER_SESSION_COOKIE, path="/")
        return {"status": "signed_out"}

    @site_app.get("/api/v1/public/auth/me", dependencies=[Depends(check_public_rate_limit)])
    async def me(
        request: Request,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
        auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        tok = request.cookies.get(USER_SESSION_COOKIE, "") or _extract_bearer(request)
        sess = auth_store.get_session(tok)
        ent = await _fetch_entitlement(
            reg, user.user_id, user_email=user.email, email_verified=user.email_verified
        )
        ent.pop("_active_raw", None)
        return {
            "user": user.model_dump(mode="json"),
            "csrf_token": sess[1] if sess else None,
            "entitlement": ent,
        }

    @site_app.get(
        "/api/v1/public/account/entitlement", dependencies=[Depends(check_public_rate_limit)]
    )
    async def entitlement(
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        ent = await _fetch_entitlement(
            reg, user.user_id, user_email=user.email, email_verified=user.email_verified
        )
        ent.pop("_active_raw", None)
        return ent

    @site_app.post(
        "/api/v1/public/subscribe",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def public_subscribe(
        req: PublicSubscribeRequest,
        request: Request,
        response: Response,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        billing = _require_client(reg, "billing-tax")
        _, g_headers = _geo_headers(request)
        fwd_headers: Dict[str, str] = {"X-Customer-User-Id": user.user_id, **g_headers}
        if idempotency_key:
            fwd_headers["Idempotency-Key"] = idempotency_key
        try:
            upstream = await billing.post_json(
                "/internal/v1/subscribe",
                req.model_dump(mode="json"),
                headers=fwd_headers,
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code not in (200, 201):
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.status_code = upstream.status_code
        response.headers["Cache-Control"] = "no-store"

        mon = reg.get("monitoring-alerts")
        if mon is not None:
            try:
                await mon.post_json("/internal/v1/alerts/evaluate", {"window_seconds": 300})
            except Exception:
                pass
        return upstream.json()

    @site_app.post(
        "/api/v1/public/subscriptions/{subscription_id}/cancel",
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def cancel_subscription(
        subscription_id: str,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        billing = _require_client(reg, "billing-tax")
        try:
            upstream = await billing.post_json(
                f"/internal/v1/subscriptions/{subscription_id}/cancel",
                {},
                headers={"X-Customer-User-Id": user.user_id},
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "no-store"
        updated = upstream.json()
        access_until = (
            updated.get("current_period_end") if updated.get("status") == "active" else None
        )
        if updated.get("status") == "active" and access_until:
            msg = (
                "Subscription canceled. Payments for charged billing periods are non-refundable "
                f"(except where required by applicable law). Full access continues until {str(access_until)[:10]}."
            )
        elif updated.get("status") == "canceled":
            msg = "Subscription canceled — no automatic charge will occur."
        else:
            msg = "Subscription has already ended."
        return {
            "subscription_id": updated.get("subscription_id"),
            "status": updated.get("status"),
            "auto_renew": updated.get("auto_renew"),
            "cancel_at_period_end": updated.get("cancel_at_period_end"),
            "canceled_at": updated.get("canceled_at"),
            "access_until": access_until,
            "refund_amount_minor": 0,
            "non_refundable": True,
            "message": msg,
        }

    @site_app.get(
        "/api/v1/public/subscriptions/{subscription_id}/members",
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def list_members(
        subscription_id: str,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        billing = _require_client(reg, "billing-tax")
        try:
            upstream = await billing.get_json(
                f"/internal/v1/subscriptions/{subscription_id}/members",
                headers={"X-Customer-User-Id": user.user_id},
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "no-store"
        return upstream.json()

    @site_app.post(
        "/api/v1/public/subscriptions/{subscription_id}/members",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def add_member(
        subscription_id: str,
        req: SubscriptionMemberCreateRequest,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        billing = _require_client(reg, "billing-tax")
        headers = {"X-Customer-User-Id": user.user_id}
        if user.email:
            headers["X-Customer-User-Email"] = user.email
        try:
            upstream = await billing.post_json(
                f"/internal/v1/subscriptions/{subscription_id}/members",
                req.model_dump(mode="json"),
                headers=headers,
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code not in (200, 201):
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "no-store"
        return upstream.json()

    @site_app.delete(
        "/api/v1/public/subscriptions/{subscription_id}/members/{member_id}",
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def remove_member(
        subscription_id: str,
        member_id: str,
        response: Response,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Dict[str, Any]:
        billing = _require_client(reg, "billing-tax")
        try:
            upstream = await billing.delete_json(
                f"/internal/v1/subscriptions/{subscription_id}/members/{member_id}",
                headers={"X-Customer-User-Id": user.user_id},
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "no-store"
        return upstream.json()

    @site_app.get(
        "/api/v1/public/downloads/{platform}", dependencies=[Depends(check_public_rate_limit)]
    )
    async def downloads(
        platform: str,
        user: CustomerPublic = Depends(require_customer_user),
    ) -> Response:
        plat = platform.strip().lower()
        if plat not in ("macos", "windows"):
            raise HTTPException(status_code=400, detail="Platform must be 'macos' or 'windows'.")
        ent = await _fetch_entitlement(
            reg, user.user_id, user_email=user.email, email_verified=user.email_verified
        )
        active = ent.get("_active_raw") or []
        if not active:
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail="An active subscription is required to download CodeClap.",
            )
        matching = active[0]
        zip_bytes, filename, sha256_hex = build_platform_package(
            platform=plat,
            app_version=get_settings().app_version,
            subscription_id=str(matching.get("subscription_id") or "sub"),
            plan_tier=str(matching.get("plan_tier") or "individual"),
        )
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-SHA256": sha256_hex,
                "Cache-Control": "no-store",
            },
        )

    return site_app


app = create_app()
