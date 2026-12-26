"""Shared payment gateway webhook confirmation, unlock, and email notification handler.

Guarantees:
- Never unlocks any subscription unless a verified gateway event confirms full payment
  for the matching currency and subscription.
- Unlocks complete CodeClap service immediately inside the store lock on confirmation.
- Dispatches a payment confirmation email idempotently (at most once per event_id).
- Records audit entries and never logs raw card PANs, secrets, or unmasked emails.
"""

import re
from typing import Any, Dict, Optional

from app.admin.alerts import AlertEngine
from app.admin.models import PaymentCreateRequest, PaymentStatus
from app.admin.notifications import send_payment_confirmed_email
from app.admin.store import AdminOperationsStore
from app.admin.tax import get_country_tax_profile, resolve_country_for_webhook
from app.admin.user_auth import CustomerAuthStore, get_customer_auth_store
from app.core.config import Settings, get_settings

_STRIPE_ORG_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")

_SUCCESS_EVENTS = frozenset(
    {
        "invoice.payment_succeeded",
        "checkout.session.completed",
        "checkout.session.async_payment_succeeded",
        "payment_intent.succeeded",
    }
)
_FAILURE_EVENTS = frozenset(
    {
        "invoice.payment_failed",
        "checkout.session.async_payment_failed",
        "payment_intent.payment_failed",
    }
)


def _extract_nonneg_int(val: Any) -> Optional[int]:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def _extract_sub_ref(obj: Dict[str, Any]) -> Optional[str]:
    raw_meta = obj.get("metadata")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    for cand in (
        meta.get("subscription_id"),
        obj.get("client_reference_id"),
        obj.get("subscription"),
    ):
        if isinstance(cand, str) and cand.strip():
            return cand.strip()[:64]
    return None


def _extract_amount(event_type: str, obj: Dict[str, Any]) -> int:
    if event_type == "invoice.payment_succeeded":
        val = _extract_nonneg_int(obj.get("amount_paid"))
    elif event_type == "invoice.payment_failed":
        val = _extract_nonneg_int(obj.get("amount_due"))
    elif event_type in (
        "checkout.session.completed",
        "checkout.session.async_payment_succeeded",
        "checkout.session.async_payment_failed",
    ):
        val = _extract_nonneg_int(obj.get("amount_total"))
    else:
        val = _extract_nonneg_int(obj.get("amount_received"))
        if val is None:
            val = _extract_nonneg_int(obj.get("amount"))
    return val if val is not None else 0


def _extract_invoice_or_ref(event_type: str, obj: Dict[str, Any]) -> Optional[str]:
    if event_type.startswith("invoice."):
        raw = obj.get("id")
    elif event_type.startswith("checkout.session."):
        raw = obj.get("invoice") or obj.get("payment_intent") or obj.get("id")
    else:
        raw = obj.get("invoice") or obj.get("id")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()[:128]
    return None


def _extract_country_hint(obj: Dict[str, Any]) -> Optional[str]:
    cust_addr = obj.get("customer_address")
    if isinstance(cust_addr, dict) and cust_addr.get("country"):
        return str(cust_addr.get("country"))
    cust_details = obj.get("customer_details")
    if isinstance(cust_details, dict):
        addr = cust_details.get("address")
        if isinstance(addr, dict) and addr.get("country"):
            return str(addr.get("country"))
    if obj.get("account_country"):
        return str(obj.get("account_country"))
    return None


def _extract_customer_email(obj: Dict[str, Any]) -> Optional[str]:
    for cand in (
        obj.get("customer_email"),
        obj.get("receipt_email"),
        (
            obj.get("customer_details", {}).get("email")
            if isinstance(obj.get("customer_details"), dict)
            else None
        ),
    ):
        if isinstance(cand, str) and cand.strip():
            return cand.strip().lower()[:160]
    return None


def _safe_org_id(obj: Dict[str, Any], matched_org_id: Optional[str]) -> str:
    if matched_org_id:
        return matched_org_id
    raw_org_id = str(obj.get("customer") or "unknown-org")
    sanitized_org = _STRIPE_ORG_SAFE_RE.sub("-", raw_org_id).strip("-")[:64]
    return sanitized_org if (sanitized_org and sanitized_org[0].isalnum()) else "stripe-org"


async def process_stripe_webhook_event(
    event: Dict[str, Any],
    *,
    store: AdminOperationsStore,
    alerts: Optional[AlertEngine] = None,
    auth_store: Optional[CustomerAuthStore] = None,
    settings: Optional[Settings] = None,
) -> Dict[str, Any]:
    """Processes a verified Stripe webhook event, unlocking only on confirmed full payment."""
    cfg = settings or get_settings()
    cust_auth = auth_store or get_customer_auth_store()
    event_id = str(event.get("id") or "")[:128]
    event_type = str(event.get("type") or "")
    obj = ((event.get("data") or {}).get("object")) if isinstance(event.get("data"), dict) else {}
    if not isinstance(obj, dict):
        obj = {}

    if event_type not in _SUCCESS_EVENTS and event_type not in _FAILURE_EVENTS:
        return {"status": "ignored", "event_type": event_type}

    # `checkout.session.completed` fires for async methods too; only unlock if `paid`.
    if (
        event_type == "checkout.session.completed"
        and str(obj.get("payment_status") or "").lower() != "paid"
    ):
        store.record_audit(
            actor_user_id="stripe-webhook",
            actor_email="stripe@webhook.local",
            action="stripe_checkout_unpaid_kept_locked",
            target=f"{event_id}:payment_status={obj.get('payment_status')}",
        )
        return {
            "status": "awaiting_payment",
            "event_type": event_type,
            "subscription_unlocked": False,
            "email_notified": False,
        }

    is_success = event_type in _SUCCESS_EVENTS
    sub_ref = _extract_sub_ref(obj)
    matched_sub = store.find_subscription_for_gateway(sub_ref)
    amount = _extract_amount(event_type, obj)
    raw_currency = str(obj.get("currency") or "USD").upper()[:3]
    if len(raw_currency) != 3 or not raw_currency.isalpha():
        raw_currency = "USD"
    resolved_country = resolve_country_for_webhook(
        _extract_country_hint(obj), raw_currency, cfg.billing_seller_country
    )
    resolved_currency = (
        matched_sub.currency
        if matched_sub is not None and matched_sub.currency.upper() == raw_currency
        else get_country_tax_profile(resolved_country).currency
    )
    raw_tax = _extract_nonneg_int(obj.get("tax"))
    inv_id = _extract_invoice_or_ref(event_type, obj)
    raw_ext_sub = obj.get("subscription")
    ext_sub_id = (
        raw_ext_sub.strip()[:128] if isinstance(raw_ext_sub, str) and raw_ext_sub.strip() else None
    )

    pay_status = PaymentStatus.SUCCEEDED if is_success else PaymentStatus.FAILED
    rec, created = store.record_payment(
        PaymentCreateRequest(
            subscription_id=matched_sub.subscription_id if matched_sub else sub_ref,
            org_id=_safe_org_id(obj, matched_sub.org_id if matched_sub else None),
            country_code=(
                matched_sub.country_code
                if matched_sub is not None and matched_sub.currency.upper() == raw_currency
                else resolved_country
            ),
            amount_cents=amount,
            currency=resolved_currency,
            tax_inclusive=True,
            override_tax_amount_minor=raw_tax,
            status=pay_status,
            provider="stripe",
            external_invoice_id=inv_id,
            external_event_id=event_id or None,
            masked_payment_method="Stripe Payment",
            failure_reason=None if is_success else f"Gateway event {event_type}",
        ),
        seller_country_code=cfg.billing_seller_country,
    )

    if created:
        store.record_audit(
            actor_user_id="stripe-webhook",
            actor_email="stripe@webhook.local",
            action=f"stripe_{event_type.replace('.', '_')}",
            target=(
                f"{rec.payment_id}:{rec.org_id}:{rec.status.value}:"
                f"{rec.country_code}:{rec.currency}:{rec.total_minor}"
            ),
        )

    unlocked = False
    unlock_reason = "no_matching_subscription"
    email_notified = False
    email_status = "not_applicable"
    unlocked_sub_id: Optional[str] = matched_sub.subscription_id if matched_sub else None

    if is_success and sub_ref:
        sub_after, outcome = store.confirm_subscription_payment(
            sub_ref,
            amount_paid_minor=amount,
            currency=raw_currency,
            provider="stripe",
            event_id=event_id or rec.payment_id,
            invoice_id=inv_id,
            external_subscription_id=ext_sub_id,
        )
        unlock_reason = outcome
        if outcome in ("amount_mismatch", "currency_mismatch") and sub_after is not None:
            store.record_audit(
                actor_user_id="stripe-webhook",
                actor_email="stripe@webhook.local",
                action=f"payment_confirmation_{outcome}",
                target=(
                    f"{sub_after.subscription_id}:expected={sub_after.total_with_tax_minor}"
                    f" {sub_after.currency}:got={amount} {raw_currency}:event={event_id}"
                ),
            )
            if alerts is not None:
                await alerts.evaluate_all(store=store, settings=cfg)
            return {
                "status": "rejected_mismatch",
                "reason": outcome,
                "payment_id": rec.payment_id,
                "subscription_id": sub_after.subscription_id,
                "subscription_unlocked": False,
                "email_notified": False,
            }

        if outcome == "confirmed" and sub_after is not None:
            unlocked = True
            unlocked_sub_id = sub_after.subscription_id
            store.record_audit(
                actor_user_id="stripe-webhook",
                actor_email="stripe@webhook.local",
                action="subscription_unlocked_payment_confirmed",
                target=(
                    f"{sub_after.subscription_id}:{sub_after.plan_tier}:"
                    f"{amount} {raw_currency}:event={event_id}"
                ),
            )
            # Send confirmation email at most once per confirmation event.
            dedup_event_id = event_id or rec.payment_id
            if not store.has_sent_confirmation_email(sub_after.subscription_id, dedup_event_id):
                to_email = store.get_subscription_contact_email(sub_after.subscription_id)
                if not to_email and sub_after.owner_user_id:
                    owner = cust_auth.get_user_by_id(sub_after.owner_user_id)
                    if owner and owner.email:
                        to_email = owner.email
                if not to_email:
                    to_email = _extract_customer_email(obj)
                mail_res = await send_payment_confirmed_email(
                    to_email=to_email,
                    subscription=sub_after,
                    amount_paid_minor=amount,
                    invoice_id=inv_id,
                    event_id=dedup_event_id,
                    settings=cfg,
                )
                email_notified = bool(mail_res.get("sent"))
                email_status = str(
                    "sent" if email_notified else (mail_res.get("reason") or "failed")
                )
                if email_notified:
                    store.mark_confirmation_email_sent(sub_after.subscription_id, dedup_event_id)
                store.record_audit(
                    actor_user_id="stripe-webhook",
                    actor_email="stripe@webhook.local",
                    action=(
                        "payment_confirmation_email_sent"
                        if email_notified
                        else "payment_confirmation_email_deferred"
                    ),
                    target=f"{sub_after.subscription_id}:channel={mail_res.get('channel')}:status={email_status}",
                )
            else:
                email_status = "duplicate_suppressed"
        elif outcome == "already_confirmed" and sub_after is not None:
            unlocked = True
            unlocked_sub_id = sub_after.subscription_id
            email_status = "duplicate_suppressed"
    elif not is_success and matched_sub is not None:
        unlock_reason = "payment_failed_kept_locked"

    if created and alerts is not None:
        await alerts.evaluate_all(store=store, settings=cfg)

    return {
        "status": "processed" if created else "duplicate",
        "payment_id": rec.payment_id,
        "subscription_id": unlocked_sub_id,
        "subscription_unlocked": unlocked,
        "unlock_reason": unlock_reason,
        "email_notified": email_notified,
        "email_status": email_status,
    }
