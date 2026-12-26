"""Public product website & checkout API strictly synced with AdminOperationsStore.

Pricing, discounts, currency, and taxes are ALWAYS calculated authoritatively on the server.
Zero raw card numbers (PANs) or CVVs are ever accepted; paid orders stay pending/trialing
until confirmed by an admin invoice payment or a verified Stripe HMAC webhook.
"""

import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, Query, Response, status
from pydantic import BaseModel, Field, field_validator

from app.admin.alerts import AlertEngine, get_alert_engine
from app.admin.catalog import (
    PLATFORM_CATALOG,
    build_public_catalog,
    build_public_quote,
)
from app.admin.models import (
    PaymentCreateRequest,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionStatus,
    _reject_raw_pan,
)
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.tax import normalize_country_code, validate_tax_id
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/public", tags=["Public Website & Checkout"])

_EMAIL_SAFE_RE = re.compile(r"^[^@\s\r\n]{1,64}@[^@\s\r\n]+\.[^@\s\r\n]{2,}$")
_IDEM_KEY_SAFE_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")

# Bounded in-memory idempotency cache to prevent accidental double-click duplicates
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


class PublicQuoteRequest(BaseModel):
    plan_tier: str = Field(..., pattern=r"^(community_byok|team_flat|enterprise_vpc)$")
    country_code: str = Field(default="US", min_length=2, max_length=2)
    seats: int = Field(default=1, ge=1, le=100_000)
    billing_cycle: str = Field(default="monthly", pattern=r"^(monthly|annual)$")
    platform: str = Field(default="macos", pattern=r"^(macos|windows|both)$")
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False

    @field_validator("country_code")
    @classmethod
    def check_country(cls, v: str) -> str:
        return normalize_country_code(v)

    @field_validator("customer_tax_id")
    @classmethod
    def check_tax_id(cls, v: Optional[str]) -> Optional[str]:
        return validate_tax_id(v)


class PublicSubscribeRequest(BaseModel):
    org_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    org_name: str = Field(..., min_length=1, max_length=120)
    contact_email: str = Field(..., min_length=5, max_length=160)
    plan_tier: str = Field(..., pattern=r"^(community_byok|team_flat|enterprise_vpc)$")
    country_code: str = Field(default="US", min_length=2, max_length=2)
    seats: int = Field(default=1, ge=1, le=100_000)
    billing_cycle: str = Field(default="monthly", pattern=r"^(monthly|annual)$")
    platform: str = Field(default="macos", pattern=r"^(macos|windows|both)$")
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False
    masked_payment_method: Optional[str] = Field(default=None, max_length=64)
    accepted_terms: bool = Field(...)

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

    @field_validator("accepted_terms")
    @classmethod
    def check_terms(cls, v: bool) -> bool:
        if not v:
            raise ValueError("You must accept the terms and privacy notice to continue.")
        return v


@router.get("/catalog", dependencies=[Depends(check_api_rate_limit)])
async def get_public_catalog(
    response: Response,
    country: str = Query(default="US", min_length=2, max_length=2),
) -> Dict[str, Any]:
    """Returns localized plans, macOS/Windows platform metadata, features, and country taxes."""
    response.headers["Cache-Control"] = "public, max-age=60"
    settings = get_settings()
    return build_public_catalog(
        country_code=country,
        payments_enabled=settings.payments_enabled,
    )


@router.post("/quote", dependencies=[Depends(check_api_rate_limit)])
async def get_public_quote(
    req: PublicQuoteRequest,
    response: Response,
) -> Dict[str, Any]:
    """Returns an authoritative server-computed plan, discount, currency, and tax quote."""
    _set_no_store(response)
    settings = get_settings()
    return build_public_quote(
        plan_tier=req.plan_tier,
        country_code=req.country_code,
        seats=req.seats,
        billing_cycle=req.billing_cycle,
        platform=req.platform,
        seller_country_code=settings.billing_seller_country,
        customer_tax_id=req.customer_tax_id,
        is_b2b=req.is_b2b,
    )


@router.post(
    "/subscribe",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def submit_public_subscription(
    req: PublicSubscribeRequest,
    response: Response,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> Dict[str, Any]:
    """Creates a PCI-safe subscription & payment record synced directly into Admin Console."""
    _set_no_store(response)
    safe_idem: Optional[str] = None
    if idempotency_key:
        cand = idempotency_key.strip()
        if _IDEM_KEY_SAFE_RE.fullmatch(cand):
            safe_idem = f"{req.org_id}:{cand}"
            with _idem_lock:
                cached = _idem_results.get(safe_idem)
                if cached is not None:
                    response.status_code = status.HTTP_200_OK
                    return dict(cached, duplicate=True)

    settings = get_settings()
    quote = build_public_quote(
        plan_tier=req.plan_tier,
        country_code=req.country_code,
        seats=req.seats,
        billing_cycle=req.billing_cycle,
        platform=req.platform,
        seller_country_code=settings.billing_seller_country,
        customer_tax_id=req.customer_tax_id,
        is_b2b=req.is_b2b,
    )

    is_free = quote["subtotal_minor"] == 0
    sub_status = SubscriptionStatus.ACTIVE if is_free else SubscriptionStatus.TRIALING
    pay_status = PaymentStatus.SUCCEEDED if is_free else PaymentStatus.PENDING
    provider = "stripe" if (settings.payments_enabled and not is_free) else "manual"
    masked_email = _mask_email(req.contact_email)
    period_days = 365 if req.billing_cycle == "annual" else 30
    payment_label = req.masked_payment_method or (
        "Free BYOK Tier"
        if is_free
        else (
            "Stripe Checkout Pending"
            if settings.payments_enabled
            else f"Invoice Request ({PLATFORM_CATALOG[req.platform]['name']})"
        )
    )

    # Store monthly equivalent subtotal in MRR when annual, while recording full cycle invoice below
    monthly_equiv_subtotal = (
        round(quote["subtotal_minor"] / 12)
        if req.billing_cycle == "annual"
        else quote["subtotal_minor"]
    )

    sub_req = SubscriptionCreateRequest(
        org_id=req.org_id,
        org_name=req.org_name,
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
        masked_payment_method=payment_label[:64],
        current_period_end=datetime.now(timezone.utc) + timedelta(days=period_days),
    )
    sub_rec = store.create_subscription(
        sub_req, seller_country_code=settings.billing_seller_country
    )

    pay_req = PaymentCreateRequest(
        subscription_id=sub_rec.subscription_id,
        org_id=req.org_id,
        country_code=quote["country_code"],
        amount_cents=quote["subtotal_minor"],
        currency=quote["currency"],
        customer_tax_id=req.customer_tax_id,
        is_b2b=req.is_b2b,
        status=pay_status,
        provider=provider,
        external_event_id=f"web-{safe_idem}" if safe_idem else None,
        masked_payment_method=payment_label[:64],
    )
    pay_rec, _ = store.record_payment(pay_req, seller_country_code=settings.billing_seller_country)

    store.record_audit(
        actor_user_id="public-website",
        actor_email=masked_email,
        action="website_subscription_requested",
        target=(
            f"{sub_rec.subscription_id}:{req.org_id}:{req.plan_tier}:{req.platform}:"
            f"{quote['billing_cycle']}:{quote['country_code']}:{quote['currency']}:"
            f"{quote['total_minor']}"
        ),
    )
    logger.info(
        "AUDIT website_subscription sub=%s pay=%s tier=%s platform=%s country=%s currency=%s",
        sub_rec.subscription_id,
        pay_rec.payment_id,
        req.plan_tier,
        req.platform,
        quote["country_code"],
        quote["currency"],
    )
    await alerts.evaluate_all(store=store)

    platform_meta = PLATFORM_CATALOG[req.platform]
    confirmation: Dict[str, Any] = {
        "duplicate": False,
        "subscription_id": sub_rec.subscription_id,
        "payment_id": pay_rec.payment_id,
        "subscription_status": sub_rec.status.value,
        "payment_status": pay_rec.status.value,
        "mode": (
            "activated_free"
            if is_free
            else (
                "awaiting_provider_confirmation"
                if settings.payments_enabled
                else "invoice_pending_admin_confirmation"
            )
        ),
        "org_id": sub_rec.org_id,
        "plan_tier": quote["plan_tier"],
        "plan_name": quote["plan_name"],
        "platform": req.platform,
        "platform_name": platform_meta["name"],
        "billing_cycle": quote["billing_cycle"],
        "seats": quote["seats"],
        "country_code": quote["country_code"],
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
    }

    if safe_idem:
        with _idem_lock:
            if len(_idem_results) >= _MAX_IDEM_KEYS:
                _idem_results.clear()
            _idem_results[safe_idem] = confirmation

    return confirmation
