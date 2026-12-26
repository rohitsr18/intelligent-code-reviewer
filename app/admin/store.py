"""Thread-safe PCI-safe store for subscriptions, payments, and admin audit logs."""

import threading
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Set

from app.admin.models import (
    AdminAuditEntry,
    PaymentCreateRequest,
    PaymentRecord,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionRecord,
    SubscriptionStatus,
)
from app.security.sanitizer import get_cached_sanitizer


class AdminOperationsStore:
    """Bounded thread-safe store for subscriptions, billing metadata, and admin audit trail."""

    def __init__(self, max_payments: int = 5000, max_audit: int = 2000) -> None:
        self._lock = threading.Lock()
        self._subscriptions: Dict[str, SubscriptionRecord] = {}
        self._payments: Deque[PaymentRecord] = deque(maxlen=max_payments)
        self._seen_event_ids: Set[str] = set()
        self._audit: Deque[AdminAuditEntry] = deque(maxlen=max_audit)

    def create_subscription(self, req: SubscriptionCreateRequest) -> SubscriptionRecord:
        now = datetime.now(timezone.utc)
        sub_id = f"sub-{uuid.uuid4().hex[:10]}"
        san = get_cached_sanitizer()
        rec = SubscriptionRecord(
            subscription_id=sub_id,
            org_id=req.org_id,
            org_name=san.sanitize_metadata(req.org_name) or req.org_name,
            plan_tier=req.plan_tier,
            status=req.status,
            monthly_amount_cents=req.monthly_amount_cents,
            currency=req.currency,
            seats=req.seats,
            provider=req.provider,
            external_subscription_id=req.external_subscription_id,
            masked_payment_method=req.masked_payment_method,
            current_period_start=now,
            current_period_end=req.current_period_end or (now + timedelta(days=30)),
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._subscriptions[sub_id] = rec
        return rec

    def update_subscription_status(
        self, subscription_id: str, status: SubscriptionStatus
    ) -> Optional[SubscriptionRecord]:
        with self._lock:
            existing = self._subscriptions.get(subscription_id)
            if existing is None:
                return None
            updated = existing.model_copy(
                update={"status": status, "updated_at": datetime.now(timezone.utc)}
            )
            self._subscriptions[subscription_id] = updated
            return updated

    def list_subscriptions(
        self, *, status: Optional[SubscriptionStatus] = None
    ) -> List[SubscriptionRecord]:
        with self._lock:
            items = list(self._subscriptions.values())
        if status is not None:
            items = [s for s in items if s.status == status]
        return sorted(items, key=lambda s: s.updated_at, reverse=True)

    def record_payment(self, req: PaymentCreateRequest) -> tuple:
        """Records a payment idempotently by external_event_id. Returns (record, created_bool)."""
        san = get_cached_sanitizer()
        with self._lock:
            if req.external_event_id and req.external_event_id in self._seen_event_ids:
                existing = next(
                    (p for p in self._payments if p.external_event_id == req.external_event_id),
                    None,
                )
                if existing is not None:
                    return existing, False

            rec = PaymentRecord(
                payment_id=f"pay-{uuid.uuid4().hex[:10]}",
                subscription_id=req.subscription_id,
                org_id=req.org_id,
                amount_cents=req.amount_cents,
                currency=req.currency,
                status=req.status,
                provider=req.provider,
                external_invoice_id=req.external_invoice_id,
                external_event_id=req.external_event_id,
                masked_payment_method=req.masked_payment_method,
                failure_reason=(
                    san.sanitize_metadata(req.failure_reason) if req.failure_reason else None
                ),
            )
            self._payments.appendleft(rec)
            if req.external_event_id:
                self._seen_event_ids.add(req.external_event_id)
                if len(self._seen_event_ids) > 10_000:
                    self._seen_event_ids = {
                        p.external_event_id for p in self._payments if p.external_event_id
                    }
            return rec, True

    def list_payments(
        self, *, status: Optional[PaymentStatus] = None, limit: int = 100
    ) -> List[PaymentRecord]:
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            items = list(self._payments)
        if status is not None:
            items = [p for p in items if p.status == status]
        return items[:safe_limit]

    def billing_summary(self) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        soon = now + timedelta(days=7)
        with self._lock:
            subs = list(self._subscriptions.values())
            payments = list(self._payments)

        mrr_cents = sum(
            s.monthly_amount_cents for s in subs if s.status == SubscriptionStatus.ACTIVE
        )
        expiring_soon = [
            s.subscription_id
            for s in subs
            if s.status == SubscriptionStatus.ACTIVE
            and s.current_period_end is not None
            and now <= s.current_period_end <= soon
        ]
        past_due_subs = [s.subscription_id for s in subs if s.status == SubscriptionStatus.PAST_DUE]
        collected_cents = sum(
            p.amount_cents for p in payments if p.status == PaymentStatus.SUCCEEDED
        )
        refunded_cents = sum(p.amount_cents for p in payments if p.status == PaymentStatus.REFUNDED)
        failed_payments = [p for p in payments if p.status == PaymentStatus.FAILED]

        return {
            "mrr_cents": mrr_cents,
            "arr_cents": mrr_cents * 12,
            "collected_revenue_cents": collected_cents,
            "refunded_cents": refunded_cents,
            "currency": "USD",
            "subscriptions_total": len(subs),
            "subscriptions_active": sum(1 for s in subs if s.status == SubscriptionStatus.ACTIVE),
            "subscriptions_trialing": sum(
                1 for s in subs if s.status == SubscriptionStatus.TRIALING
            ),
            "subscriptions_past_due": len(past_due_subs),
            "subscriptions_expiring_7d": len(expiring_soon),
            "payments_total": len(payments),
            "payments_failed": len(failed_payments),
            "expiring_subscription_ids": expiring_soon[:20],
            "past_due_subscription_ids": past_due_subs[:20],
        }

    def record_audit(
        self, *, actor_user_id: str, actor_email: str, action: str, target: str
    ) -> AdminAuditEntry:
        san = get_cached_sanitizer()
        entry = AdminAuditEntry(
            audit_id=f"aud-{uuid.uuid4().hex[:10]}",
            actor_user_id=san.sanitize_metadata(actor_user_id) or actor_user_id,
            actor_email=san.sanitize_metadata(actor_email) or actor_email,
            action=san.sanitize_metadata(action) or action,
            target=san.sanitize_metadata(target) or target,
        )
        with self._lock:
            self._audit.appendleft(entry)
        return entry

    def list_audit_logs(self, limit: int = 100) -> List[AdminAuditEntry]:
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            return list(self._audit)[:safe_limit]


_store_instance: Optional[AdminOperationsStore] = None
_store_lock = threading.Lock()


def get_admin_store() -> AdminOperationsStore:
    global _store_instance
    if _store_instance is None:
        with _store_lock:
            if _store_instance is None:
                _store_instance = AdminOperationsStore()
    return _store_instance
