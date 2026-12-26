"""Billing & Country Tax Microservice — owns ledger, subscriptions, FX catalog & Stripe webhook.

Zero access to LLM APIs, Firestore review code, BigQuery, or GitHub/GitLab credentials.
Internal endpoints require OIDC or shared-secret service auth (`verify_internal_request`).
"""

import json
import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from app.admin.alerts import verify_stripe_signature
from app.admin.catalog import (
    PLATFORM_CATALOG,
    build_public_catalog,
    build_public_quote,
    parse_regional_pricing_overrides,
)
from app.admin.geo import resolve_internal_geo
from app.admin.models import (
    AdminAuditEntry,
    PaymentCreateRequest,
    PaymentRecord,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionMemberCreateRequest,
    SubscriptionRecord,
    SubscriptionStatus,
    SubscriptionStatusUpdateRequest,
    TaxQuoteRequest,
)
from app.admin.store import AdminOperationsStore, SubscriptionMemberError, get_admin_store
from app.admin.tax import (
    TAX_DISCLAIMER,
    calculate_tax,
    get_country_tax_profile,
    list_country_tax_profiles,
    resolve_country_for_webhook,
)
from app.api.v1.public_site import (
    _IDEM_KEY_SAFE_RE,
    PublicQuoteRequest,
    PublicSubscribeRequest,
    _mask_email,
)
from app.core.config import get_settings
from app.core.pricing import (
    CARD_BRAND_LABELS,
    TRIAL_DAYS,
    TRIAL_DUNNING_RETRY_OFFSETS_HOURS,
)
from app.microservices import create_service_app, verify_internal_request

logger = logging.getLogger(__name__)
_STRIPE_ORG_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_STRIPE_WEBHOOK_BYTES = 1_048_576

_idem_lock = threading.Lock()
_idem_results: Dict[str, Dict[str, Any]] = {}
_MAX_IDEM_KEYS = 2000


class AuditAppendRequest(BaseModel):
    actor_user_id: str = Field(..., min_length=1, max_length=128)
    actor_email: str = Field(..., min_length=1, max_length=254)
    action: str = Field(..., min_length=1, max_length=128)
    target: str = Field(..., min_length=1, max_length=256)


def _seller_country_and_currency() -> tuple:
    seller = get_settings().billing_seller_country.strip().upper()
    try:
        cur = get_country_tax_profile(seller).currency
    except ValueError:
        seller = "US"
        cur = "USD"
    return seller, cur


def create_app(*, store: Optional[AdminOperationsStore] = None) -> FastAPI:
    ops_store = store or get_admin_store()
    billing_app = create_service_app(
        "billing-tax",
        title="CodeClap — Billing, Multi-Currency & Tax Microservice",
    )

    @billing_app.get(
        "/internal/v1/catalog",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_catalog(
        request: Request,
        country: Optional[str] = Query(default=None, min_length=2, max_length=2),
    ) -> Dict[str, Any]:
        settings = get_settings()
        geo = resolve_internal_geo(
            request.headers,
            trust_geo_headers=settings.trust_geo_headers,
            default_country=settings.default_geo_country,
        )
        overrides = parse_regional_pricing_overrides(settings.regional_pricing_overrides_json)
        return build_public_catalog(
            country_code=country or geo.country_code,
            payments_enabled=settings.payments_enabled,
            detected_country_code=geo.country_code,
            geo_source=geo.source,
            geo_detected=geo.detected,
            geo_price_protection_mode=settings.geo_price_protection_mode,
            regional_overrides=overrides,
        )

    @billing_app.post(
        "/internal/v1/quote",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_quote(req: PublicQuoteRequest, request: Request) -> Dict[str, Any]:
        settings = get_settings()
        seller, _ = _seller_country_and_currency()
        geo = resolve_internal_geo(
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
            seller_country_code=seller,
            customer_tax_id=req.customer_tax_id,
            is_b2b=req.is_b2b,
            detected_country_code=geo.country_code,
            geo_source=geo.source,
            geo_detected=geo.detected,
            geo_price_protection_mode=settings.geo_price_protection_mode,
            regional_overrides=overrides,
        )

    @billing_app.post(
        "/internal/v1/subscribe",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_subscribe(
        req: PublicSubscribeRequest,
        request: Request,
        response: Response,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        owner_user_id: Optional[str] = Header(default=None, alias="X-Customer-User-Id"),
    ) -> Dict[str, Any]:
        safe_owner = (owner_user_id or "").strip()
        if not safe_owner:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required X-Customer-User-Id header.",
            )
        effective_org_id = (
            (req.org_id or f"ind-{safe_owner}")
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
                # Scope idempotency strictly to (owner_user_id, org_id, key) to prevent cross-user leaks
                safe_idem = f"{safe_owner}:{effective_org_id}:{cand}"
                with _idem_lock:
                    cached = _idem_results.get(safe_idem)
                    if cached is not None:
                        response.status_code = status.HTTP_200_OK
                        return dict(cached, duplicate=True)

        settings = get_settings()
        seller, _ = _seller_country_and_currency()
        geo = resolve_internal_geo(
            request.headers,
            trust_geo_headers=settings.trust_geo_headers,
            default_country=settings.default_geo_country,
        )
        trial_eligible = not ops_store.has_used_trial(owner_user_id)
        overrides = parse_regional_pricing_overrides(settings.regional_pricing_overrides_json)
        quote = build_public_quote(
            plan_tier=req.plan_tier,
            country_code=req.country_code,
            seats=req.seats,
            billing_cycle=req.billing_cycle,
            platform=req.platform,
            seller_country_code=seller,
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
            ops_store.record_audit(
                actor_user_id=owner_user_id or "public-site",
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
        sub_status = SubscriptionStatus.TRIALING
        pay_status = PaymentStatus.PENDING
        provider = "stripe" if settings.payments_enabled else "manual"
        period_days = 365 if req.billing_cycle == "annual" else 30
        brand_label = CARD_BRAND_LABELS.get(req.card_brand, req.card_brand.title())
        if req.card_brand == "upi":
            payment_label = req.masked_payment_method or (
                "UPI AutoPay (7-day trial)"
                if eff_trial_days > 0
                else "UPI AutoPay (checkout pending)"
            )
        else:
            card_suffix = f" •••• {req.card_last4}" if req.card_last4 else ""
            payment_label = req.masked_payment_method or (
                f"{brand_label}{card_suffix} (7-day trial)"
                if eff_trial_days > 0
                else f"{brand_label}{card_suffix} (checkout pending)"
            )
        monthly_equiv_subtotal = (
            round(quote["subtotal_minor"] / 12)
            if req.billing_cycle == "annual"
            else quote["subtotal_minor"]
        )
        sub_rec = ops_store.create_subscription(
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
                owner_user_id=safe_owner,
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
            seller_country_code=seller,
        )
        pay_rec, _ = ops_store.record_payment(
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
            seller_country_code=seller,
        )
        ops_store.record_audit(
            actor_user_id=safe_owner,
            actor_email=masked_email,
            action="website_subscription_requested",
            target=(
                f"{sub_rec.subscription_id}:{effective_org_id}:{req.plan_tier}:{req.platform}:"
                f"{quote['billing_cycle']}:{quote['country_code']}:{quote['currency']}:"
                f"{quote['total_minor']}:trial={eff_trial_days}d:card={req.card_brand}:"
                f"geo={quote['detected_country_code']}:"
                f"pricing={quote['pricing_country_code']}:floor={quote['price_floor_applied']}"
            ),
        )
        platform_meta = PLATFORM_CATALOG[req.platform]
        confirmation: Dict[str, Any] = {
            "duplicate": False,
            "subscription_id": sub_rec.subscription_id,
            "payment_id": pay_rec.payment_id,
            "subscription_status": sub_rec.status.value,
            "payment_status": pay_rec.status.value,
            "download_ready": eff_trial_days > 0,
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
                "trial_active_hosted_card_tokenization"
                if (eff_trial_days > 0 and settings.payments_enabled)
                else (
                    "trial_active_card_pending_provider"
                    if eff_trial_days > 0
                    else (
                        "awaiting_provider_confirmation"
                        if settings.payments_enabled
                        else "invoice_pending_admin_confirmation"
                    )
                )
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

    @billing_app.get(
        "/internal/v1/tax-profiles",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_tax_profiles() -> Dict[str, Any]:
        seller, _ = _seller_country_and_currency()
        return {
            "seller_country": seller,
            "profiles": list_country_tax_profiles(),
            "disclaimer": TAX_DISCLAIMER,
        }

    @billing_app.post(
        "/internal/v1/tax-quote",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_tax_quote(req: TaxQuoteRequest) -> Dict[str, Any]:
        seller, _ = _seller_country_and_currency()
        return calculate_tax(
            subtotal_minor=req.subtotal_minor,
            country_code=req.country_code,
            seller_country_code=seller,
            customer_tax_id=req.customer_tax_id,
            is_b2b=req.is_b2b,
            tax_rate_override_bps=req.tax_rate_override_bps,
        )

    @billing_app.get(
        "/internal/v1/subscriptions",
        response_model=List[SubscriptionRecord],
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_list_subscriptions(
        status_filter: Optional[SubscriptionStatus] = Query(default=None, alias="status"),
        owner_user_id: Optional[str] = Query(default=None, max_length=64),
        member_email: Optional[str] = Query(default=None, max_length=160),
    ) -> List[SubscriptionRecord]:
        if member_email is not None:
            ops_store.expire_ended_subscriptions()
            return ops_store.list_member_subscriptions(member_email)
        ops_store.expire_ended_subscriptions()
        items = ops_store.list_subscriptions(status=status_filter)
        if owner_user_id is not None:
            return [s for s in items if s.owner_user_id == owner_user_id]
        return items

    @billing_app.get(
        "/internal/v1/subscriptions/{subscription_id}/members",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_list_subscription_members(
        subscription_id: str,
        owner_user_id: Optional[str] = Header(default=None, alias="X-Customer-User-Id"),
    ) -> Dict[str, Any]:
        safe_owner = (owner_user_id or "").strip()
        if not safe_owner:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required X-Customer-User-Id header.",
            )
        try:
            sub, members = ops_store.list_subscription_members(
                subscription_id, owner_user_id=safe_owner
            )
        except SubscriptionMemberError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return {
            "subscription_id": sub.subscription_id,
            "plan_tier": sub.plan_tier,
            "max_member_users": sub.max_member_users,
            "members_count": len(members),
            "members": [m.model_dump(mode="json") for m in members],
        }

    @billing_app.post(
        "/internal/v1/subscriptions/{subscription_id}/members",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_add_subscription_member(
        subscription_id: str,
        req: SubscriptionMemberCreateRequest,
        owner_user_id: Optional[str] = Header(default=None, alias="X-Customer-User-Id"),
        owner_email: Optional[str] = Header(default=None, alias="X-Customer-User-Email"),
    ) -> Dict[str, Any]:
        safe_owner = (owner_user_id or "").strip()
        if not safe_owner:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required X-Customer-User-Id header.",
            )
        try:
            member, max_users, count = ops_store.add_subscription_member(
                subscription_id,
                owner_user_id=safe_owner,
                owner_email=(owner_email or "").strip() or None,
                email=req.email,
                display_name=req.display_name,
            )
        except SubscriptionMemberError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return {
            "member": member.model_dump(mode="json"),
            "max_member_users": max_users,
            "members_count": count,
        }

    @billing_app.delete(
        "/internal/v1/subscriptions/{subscription_id}/members/{member_id}",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_remove_subscription_member(
        subscription_id: str,
        member_id: str,
        owner_user_id: Optional[str] = Header(default=None, alias="X-Customer-User-Id"),
    ) -> Dict[str, Any]:
        safe_owner = (owner_user_id or "").strip()
        if not safe_owner:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required X-Customer-User-Id header.",
            )
        try:
            removed, max_users, count = ops_store.remove_subscription_member(
                subscription_id, member_id, owner_user_id=safe_owner
            )
        except SubscriptionMemberError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return {
            "removed_member_id": removed.member_id,
            "max_member_users": max_users,
            "members_count": count,
        }

    @billing_app.post(
        "/internal/v1/subscriptions",
        response_model=SubscriptionRecord,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_create_subscription(req: SubscriptionCreateRequest) -> SubscriptionRecord:
        seller, _ = _seller_country_and_currency()
        return ops_store.create_subscription(req, seller_country_code=seller)

    @billing_app.post(
        "/internal/v1/subscriptions/{subscription_id}/cancel",
        response_model=SubscriptionRecord,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_cancel_subscription(
        subscription_id: str,
        owner_user_id: Optional[str] = Header(default=None, alias="X-Customer-User-Id"),
    ) -> SubscriptionRecord:
        safe_owner = (owner_user_id or "").strip()
        if not safe_owner:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required X-Customer-User-Id header.",
            )
        updated = ops_store.cancel_subscription(subscription_id, owner_user_id=safe_owner)
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Subscription not found for this account.",
            )
        return updated

    @billing_app.put(
        "/internal/v1/subscriptions/{subscription_id}/status",
        response_model=SubscriptionRecord,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_update_subscription_status(
        subscription_id: str,
        req: SubscriptionStatusUpdateRequest,
    ) -> SubscriptionRecord:
        updated = ops_store.update_subscription_status(subscription_id, req.status)
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Subscription '{subscription_id}' not found",
            )
        return updated

    @billing_app.post(
        "/internal/v1/billing/process-due-trials",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_process_due_trials() -> Dict[str, Any]:
        seller, _ = _seller_country_and_currency()
        return ops_store.process_due_trial_charges(seller_country_code=seller)

    @billing_app.get(
        "/internal/v1/payments",
        response_model=List[PaymentRecord],
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_list_payments(
        status_filter: Optional[PaymentStatus] = Query(default=None, alias="status"),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> List[PaymentRecord]:
        return ops_store.list_payments(status=status_filter, limit=limit)

    @billing_app.post(
        "/internal/v1/payments",
        response_model=PaymentRecord,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_record_payment(
        req: PaymentCreateRequest,
        response: Response,
    ) -> PaymentRecord:
        seller, _ = _seller_country_and_currency()
        rec, created = ops_store.record_payment(req, seller_country_code=seller)
        if not created:
            response.status_code = status.HTTP_200_OK
        return rec

    @billing_app.get(
        "/internal/v1/billing-summary",
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_billing_summary() -> Dict[str, Any]:
        seller, cur = _seller_country_and_currency()
        summary = ops_store.billing_summary(default_currency=cur)
        summary["seller_country"] = seller
        summary["payments_enabled"] = get_settings().payments_enabled
        return summary

    @billing_app.get(
        "/internal/v1/audit-logs",
        response_model=List[AdminAuditEntry],
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_list_audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
    ) -> List[AdminAuditEntry]:
        return ops_store.list_audit_logs(limit=limit)

    @billing_app.post(
        "/internal/v1/audit-logs",
        response_model=AdminAuditEntry,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(verify_internal_request)],
    )
    async def internal_record_audit_log(req: AuditAppendRequest) -> AdminAuditEntry:
        return ops_store.record_audit(
            actor_user_id=req.actor_user_id,
            actor_email=req.actor_email,
            action=req.action,
            target=req.target,
        )

    @billing_app.post("/api/v1/admin/webhooks/stripe", include_in_schema=True)
    async def stripe_webhook(request: Request) -> Dict[str, Any]:
        """Fail-closed Stripe HMAC-SHA256 webhook handled inside billing-tax boundary."""
        settings = get_settings()
        secret = (
            settings.stripe_webhook_secret.get_secret_value().strip()
            if settings.stripe_webhook_secret
            else ""
        )
        if not settings.payments_enabled or not secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Stripe payments webhook is disabled or unconfigured.",
            )
        raw_body = await request.body()
        if len(raw_body) > _MAX_STRIPE_WEBHOOK_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Stripe webhook payload exceeds maximum allowed size.",
            )
        ok, reason = verify_stripe_signature(
            raw_body, request.headers.get("stripe-signature", ""), secret
        )
        if not ok:
            logger.warning("AUDIT stripe_webhook_rejected reason=%s", reason)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Stripe webhook signature.",
            )
        try:
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed JSON webhook payload.",
            ) from exc
        if not isinstance(event, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Webhook payload must be a JSON object.",
            )
        event_id = str(event.get("id") or "")
        event_type = str(event.get("type") or "")
        obj = (
            ((event.get("data") or {}).get("object")) if isinstance(event.get("data"), dict) else {}
        )
        if not isinstance(obj, dict):
            obj = {}
        if event_type in ("invoice.payment_succeeded", "invoice.payment_failed"):
            raw_org_id = str(obj.get("customer") or "unknown-org")
            sanitized_org = _STRIPE_ORG_SAFE_RE.sub("-", raw_org_id).strip("-")[:64]
            safe_org_id = (
                sanitized_org if (sanitized_org and sanitized_org[0].isalnum()) else "stripe-org"
            )
            raw_amount = (
                obj.get("amount_paid")
                if event_type.endswith("succeeded")
                else obj.get("amount_due")
            )
            amount = (
                int(raw_amount)
                if isinstance(raw_amount, int)
                and not isinstance(raw_amount, bool)
                and raw_amount >= 0
                else 0
            )
            currency = str(obj.get("currency") or "USD").upper()[:3]
            if len(currency) != 3 or not currency.isalpha():
                currency = "USD"
            cust_addr = obj.get("customer_address")
            country_hint = (
                str(cust_addr.get("country") or "")
                if isinstance(cust_addr, dict)
                else str(obj.get("account_country") or "")
            )
            seller, _ = _seller_country_and_currency()
            resolved_country = resolve_country_for_webhook(country_hint or None, currency, seller)
            resolved_currency = get_country_tax_profile(resolved_country).currency
            raw_tax = obj.get("tax")
            tax_minor = (
                int(raw_tax)
                if isinstance(raw_tax, int) and not isinstance(raw_tax, bool) and raw_tax >= 0
                else None
            )
            pay_status = (
                PaymentStatus.SUCCEEDED
                if event_type.endswith("succeeded")
                else PaymentStatus.FAILED
            )
            rec, created = ops_store.record_payment(
                PaymentCreateRequest(
                    subscription_id=str(obj.get("subscription") or "")[:64] or None,
                    org_id=safe_org_id,
                    country_code=resolved_country,
                    amount_cents=amount,
                    currency=resolved_currency,
                    tax_inclusive=True,
                    override_tax_amount_minor=tax_minor,
                    status=pay_status,
                    provider="stripe",
                    external_invoice_id=str(obj.get("id") or "")[:128] or None,
                    external_event_id=event_id[:128] or None,
                    masked_payment_method="Stripe Invoice",
                    failure_reason=(
                        "Invoice payment failed" if pay_status == PaymentStatus.FAILED else None
                    ),
                ),
                seller_country_code=seller,
            )
            if created:
                ops_store.record_audit(
                    actor_user_id="stripe-webhook",
                    actor_email="stripe@webhook.local",
                    action=f"stripe_{event_type.replace('.', '_')}",
                    target=(
                        f"{rec.payment_id}:{rec.org_id}:{rec.status.value}:"
                        f"{rec.country_code}:{rec.currency}:{rec.total_minor}"
                    ),
                )
            return {"status": "processed" if created else "duplicate", "payment_id": rec.payment_id}
        return {"status": "ignored", "event_type": event_type}

    return billing_app


app = create_app()
