"""Thread-safe PCI-safe store for subscriptions, payments, country taxes, and admin audit logs."""

import threading
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from app.admin.models import (
    AdminAuditEntry,
    PaymentCreateRequest,
    PaymentRecord,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionMemberRecord,
    SubscriptionRecord,
    SubscriptionStatus,
)
from app.admin.tax import calculate_tax, get_country_tax_profile
from app.core.pricing import (
    BUSINESS_TOTAL_USERS_PER_SUB,
    MAX_TRIAL_PAYMENT_ATTEMPTS,
    TRIAL_DUNNING_RETRY_OFFSETS_HOURS,
)
from app.security.sanitizer import get_cached_sanitizer

TrialChargeCallback = Callable[[SubscriptionRecord, int], Tuple[bool, Optional[str]]]


class SubscriptionMemberError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(message)


class AdminOperationsStore:
    """Bounded thread-safe store for subscriptions, billing metadata, and admin audit trail."""

    def __init__(self, max_payments: int = 5000, max_audit: int = 2000) -> None:
        self._lock = threading.Lock()
        self._subscriptions: Dict[str, SubscriptionRecord] = {}
        self._subscription_emails: Dict[str, str] = {}
        self._subscription_members: Dict[str, List[SubscriptionMemberRecord]] = {}
        self._payments: Deque[PaymentRecord] = deque(maxlen=max_payments)
        self._seen_event_ids: Set[str] = set()
        self._notified_confirm_events: Set[str] = set()
        self._audit: Deque[AdminAuditEntry] = deque(maxlen=max_audit)

    def create_subscription(
        self,
        req: SubscriptionCreateRequest,
        *,
        seller_country_code: str = "US",
        contact_email: Optional[str] = None,
    ) -> SubscriptionRecord:
        now = datetime.now(timezone.utc)
        sub_id = f"sub-{uuid.uuid4().hex[:10]}"
        san = get_cached_sanitizer()
        tax = calculate_tax(
            subtotal_minor=req.monthly_amount_cents,
            country_code=req.country_code,
            seller_country_code=seller_country_code,
            customer_tax_id=req.customer_tax_id,
            is_b2b=req.is_b2b,
            tax_rate_override_bps=req.tax_rate_override_bps,
        )
        safe_seats = 1 if req.plan_tier == "individual" else req.seats
        max_members = (
            max(0, (BUSINESS_TOTAL_USERS_PER_SUB * safe_seats) - 1)
            if req.plan_tier == "business"
            else 0
        )
        raw_org_id = (req.org_id or "").strip()
        raw_org_name = (req.org_name or "").strip()
        if req.plan_tier == "individual":
            owner_suffix = (req.owner_user_id or uuid.uuid4().hex[:8]).replace(" ", "-")[:48]
            effective_org_id = raw_org_id or f"ind-{owner_suffix}"
            effective_org_name = raw_org_name or "Individual Plan"
        else:
            effective_org_id = raw_org_id
            effective_org_name = raw_org_name
        rec = SubscriptionRecord(
            subscription_id=sub_id,
            org_id=effective_org_id,
            org_name=san.sanitize_metadata(effective_org_name) or effective_org_name,
            plan_tier=req.plan_tier,
            status=req.status,
            country_code=tax["country_code"],
            monthly_amount_cents=req.monthly_amount_cents,
            subtotal_minor=tax["subtotal_minor"],
            currency=tax["currency"],
            minor_unit_exponent=tax["minor_unit_exponent"],
            tax_name=tax["tax_name"],
            tax_rate_bps=tax["effective_tax_rate_bps"],
            tax_rate_pct=tax["effective_tax_rate_pct"],
            tax_amount_minor=tax["tax_amount_minor"],
            total_with_tax_minor=tax["total_minor"],
            reverse_charge_applied=tax["reverse_charge_applied"],
            customer_tax_id=req.customer_tax_id,
            is_b2b=req.is_b2b,
            tax_note=tax["tax_note"],
            seats=safe_seats,
            max_member_users=max_members,
            members_count=0,
            provider=req.provider,
            platform=req.platform,
            billing_cycle=req.billing_cycle,
            owner_user_id=req.owner_user_id,
            external_subscription_id=req.external_subscription_id,
            masked_payment_method=req.masked_payment_method,
            card_brand=req.card_brand,
            card_last4=req.card_last4,
            trial_days=req.trial_days,
            trial_start_at=req.trial_start_at,
            trial_ends_at=req.trial_ends_at,
            next_charge_at=req.next_charge_at,
            auto_renew=req.auto_renew,
            current_period_start=now,
            current_period_end=req.current_period_end or (now + timedelta(days=30)),
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._subscriptions[sub_id] = rec
            self._subscription_members[sub_id] = []
            if contact_email and contact_email.strip():
                self._subscription_emails[sub_id] = contact_email.strip().lower()
        return rec

    def get_subscription_contact_email(self, subscription_id: str) -> Optional[str]:
        with self._lock:
            return self._subscription_emails.get(subscription_id)

    def find_subscription_for_gateway(self, ref: Optional[str]) -> Optional[SubscriptionRecord]:
        cleaned = (ref or "").strip()
        if not cleaned:
            return None
        with self._lock:
            exact = self._subscriptions.get(cleaned)
            if exact is not None:
                return exact
            return next(
                (
                    s
                    for s in self._subscriptions.values()
                    if s.external_subscription_id and s.external_subscription_id == cleaned
                ),
                None,
            )

    def confirm_subscription_payment(
        self,
        subscription_ref: Optional[str],
        *,
        amount_paid_minor: int,
        currency: str,
        provider: str,
        event_id: str,
        invoice_id: Optional[str] = None,
        external_subscription_id: Optional[str] = None,
        confirmed_at: Optional[datetime] = None,
    ) -> Tuple[Optional[SubscriptionRecord], str]:
        """Atomically validates gateway payment confirmation and unlocks the subscription.

        Returns (subscription_record_or_none, outcome) where outcome is one of:
        - "confirmed" (newly unlocked)
        - "already_confirmed" (idempotent duplicate)
        - "not_found"
        - "currency_mismatch" (kept locked)
        - "amount_mismatch" (kept locked)
        """
        eval_now = confirmed_at or datetime.now(timezone.utc)
        if eval_now.tzinfo is None:
            eval_now = eval_now.replace(tzinfo=timezone.utc)
        norm_cur = (currency or "").strip().upper()
        cleaned_ref = (subscription_ref or "").strip()
        if not cleaned_ref:
            return None, "not_found"

        with self._lock:
            sub = self._subscriptions.get(cleaned_ref)
            if sub is None:
                sub = next(
                    (
                        s
                        for s in self._subscriptions.values()
                        if s.external_subscription_id and s.external_subscription_id == cleaned_ref
                    ),
                    None,
                )
            if sub is None:
                return None, "not_found"

            if sub.currency.upper() != norm_cur:
                return sub, "currency_mismatch"

            expected_minor = sub.total_with_tax_minor
            if expected_minor > 0 and amount_paid_minor < expected_minor:
                return sub, "amount_mismatch"
            if amount_paid_minor <= 0 and expected_minor > 0:
                return sub, "amount_mismatch"

            if (
                sub.payment_confirmed
                and sub.status == SubscriptionStatus.ACTIVE
                and sub.payment_confirmation_event_id == event_id
            ):
                return sub, "already_confirmed"

            period_days = 365 if sub.billing_cycle == "annual" else 30
            period_end = eval_now + timedelta(days=period_days)
            updated = sub.model_copy(
                update={
                    "status": SubscriptionStatus.ACTIVE,
                    "payment_confirmed": True,
                    "payment_confirmed_at": eval_now,
                    "payment_confirmation_event_id": event_id[:128] if event_id else None,
                    "payment_confirmation_invoice_id": invoice_id[:128] if invoice_id else None,
                    "payment_confirmation_provider": provider[:32] if provider else sub.provider,
                    "external_subscription_id": (
                        external_subscription_id[:128]
                        if external_subscription_id
                        else sub.external_subscription_id
                    ),
                    "payment_attempts": max(sub.payment_attempts, 1),
                    "last_payment_attempt_at": eval_now,
                    "last_payment_failure_reason": None,
                    "auto_renew": True,
                    "cancel_at_period_end": False,
                    "canceled_at": None,
                    "cancellation_reason": None,
                    "current_period_start": eval_now,
                    "current_period_end": period_end,
                    "next_charge_at": period_end,
                    "updated_at": eval_now,
                }
            )
            self._subscriptions[sub.subscription_id] = updated
            return updated, "confirmed"

    def mark_confirmation_email_sent(
        self, subscription_id: str, event_id: str, sent_at: Optional[datetime] = None
    ) -> bool:
        """Marks a confirmation email as sent idempotently per (subscription_id, event_id)."""
        key = f"{subscription_id}:{event_id}"
        now_dt = sent_at or datetime.now(timezone.utc)
        with self._lock:
            if key in self._notified_confirm_events:
                return False
            self._notified_confirm_events.add(key)
            if len(self._notified_confirm_events) > 10_000:
                self._notified_confirm_events = set(list(self._notified_confirm_events)[-5000:])
            existing = self._subscriptions.get(subscription_id)
            if existing is not None:
                self._subscriptions[subscription_id] = existing.model_copy(
                    update={"confirmation_email_sent_at": now_dt, "updated_at": now_dt}
                )
            return True

    def has_sent_confirmation_email(self, subscription_id: str, event_id: str) -> bool:
        with self._lock:
            return f"{subscription_id}:{event_id}" in self._notified_confirm_events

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

    def has_used_trial(self, owner_user_id: Optional[str]) -> bool:
        if not owner_user_id:
            return False
        with self._lock:
            return any(
                s.owner_user_id == owner_user_id
                and (s.trial_days > 0 or s.trial_start_at is not None)
                for s in self._subscriptions.values()
            )

    def get_subscription(self, subscription_id: str) -> Optional[SubscriptionRecord]:
        with self._lock:
            return self._subscriptions.get(subscription_id)

    def expire_ended_subscriptions(self, *, now: Optional[datetime] = None) -> int:
        """Marks canceled/non-renewing subscriptions whose paid period has ended as EXPIRED."""
        eval_now = now or datetime.now(timezone.utc)
        if eval_now.tzinfo is None:
            eval_now = eval_now.replace(tzinfo=timezone.utc)
        expired_ids: List[str] = []
        with self._lock:
            for sub_id, sub in list(self._subscriptions.items()):
                if sub.status == SubscriptionStatus.ACTIVE and sub.current_period_end is not None:
                    end_dt = sub.current_period_end
                    if end_dt.tzinfo is None:
                        end_dt = end_dt.replace(tzinfo=timezone.utc)
                    if end_dt <= eval_now and (sub.cancel_at_period_end or not sub.auto_renew):
                        self._subscriptions[sub_id] = sub.model_copy(
                            update={
                                "status": SubscriptionStatus.EXPIRED,
                                "next_charge_at": None,
                                "updated_at": eval_now,
                            }
                        )
                        expired_ids.append(sub_id)
                elif sub.status == SubscriptionStatus.TRIALING and sub.trial_ends_at is not None:
                    end_dt = sub.trial_ends_at
                    if end_dt.tzinfo is None:
                        end_dt = end_dt.replace(tzinfo=timezone.utc)
                    if end_dt <= eval_now and (sub.cancel_at_period_end or not sub.auto_renew):
                        self._subscriptions[sub_id] = sub.model_copy(
                            update={
                                "status": SubscriptionStatus.EXPIRED,
                                "next_charge_at": None,
                                "updated_at": eval_now,
                            }
                        )
                        expired_ids.append(sub_id)
        for sub_id in expired_ids:
            self.record_audit(
                actor_user_id="system-billing",
                actor_email="billing@system",
                action="subscription_period_ended_expired",
                target=sub_id,
            )
        return len(expired_ids)

    def cancel_subscription(
        self, subscription_id: str, *, owner_user_id: str
    ) -> Optional[SubscriptionRecord]:
        """Owner-scoped cancellation with strict non-refundable period-end access rules.

        - TRIALING / PAST_DUE: cancels immediately so no future charge/retry runs.
        - ACTIVE (already charged): disables auto-renewal (NO refund for charged periods);
          status remains ACTIVE and full access continues until `current_period_end`.
        """
        now = datetime.now(timezone.utc)
        self.expire_ended_subscriptions(now=now)
        with self._lock:
            existing = self._subscriptions.get(subscription_id)
            if existing is None or existing.owner_user_id != owner_user_id:
                return None
            if existing.status in (SubscriptionStatus.CANCELED, SubscriptionStatus.EXPIRED):
                return existing
            if existing.status in (
                SubscriptionStatus.PENDING_PAYMENT,
                SubscriptionStatus.TRIALING,
                SubscriptionStatus.PAST_DUE,
            ):
                updated = existing.model_copy(
                    update={
                        "status": SubscriptionStatus.CANCELED,
                        "auto_renew": False,
                        "next_charge_at": None,
                        "cancel_at_period_end": True,
                        "canceled_at": existing.canceled_at or now,
                        "cancellation_reason": "canceled_by_owner",
                        "updated_at": now,
                    }
                )
            else:
                updated = existing.model_copy(
                    update={
                        "auto_renew": False,
                        "next_charge_at": None,
                        "cancel_at_period_end": True,
                        "canceled_at": existing.canceled_at or now,
                        "cancellation_reason": "canceled_by_owner",
                        "updated_at": now,
                    }
                )
            self._subscriptions[subscription_id] = updated
            return updated

    def process_due_trial_charges(
        self,
        *,
        now: Optional[datetime] = None,
        charge_fn: Optional[TrialChargeCallback] = None,
        seller_country_code: str = "US",
    ) -> Dict[str, Any]:
        """Executes idempotent Day-8 auto-charges and 8h/24h/48h retries after Day 7 ends.

        - If not canceled before `trial_ends_at` (completion of Day 7), Attempt 1 runs at
          `trial_ends_at + 8 hours` (Day 8).
        - Retries only happen if the previous attempt failed, at +24h and +48h after Day 7.
        - If payment succeeds on any attempt, status becomes ACTIVE and no further retries run.
        - If attempt 3 (+48h, Day 9) fails, the subscription is immediately CANCELED.
        """
        eval_now = now or datetime.now(timezone.utc)
        if eval_now.tzinfo is None:
            eval_now = eval_now.replace(tzinfo=timezone.utc)

        candidates: List[Tuple[SubscriptionRecord, int, str]] = []
        skipped = 0
        with self._lock:
            for sub in self._subscriptions.values():
                if (
                    sub.status not in (SubscriptionStatus.TRIALING, SubscriptionStatus.PAST_DUE)
                    or not sub.auto_renew
                    or sub.cancel_at_period_end
                    or sub.trial_ends_at is None
                    or sub.payment_attempts >= MAX_TRIAL_PAYMENT_ATTEMPTS
                ):
                    continue
                trial_end = sub.trial_ends_at
                if trial_end.tzinfo is None:
                    trial_end = trial_end.replace(tzinfo=timezone.utc)
                offset_hours = TRIAL_DUNNING_RETRY_OFFSETS_HOURS[sub.payment_attempts]
                scheduled_at = trial_end + timedelta(hours=offset_hours)
                if eval_now < scheduled_at:
                    skipped += 1
                    continue
                attempt_num = sub.payment_attempts + 1
                event_id = f"trial-charge-{sub.subscription_id}-{attempt_num}"
                if event_id in self._seen_event_ids:
                    skipped += 1
                    continue
                candidates.append((sub, attempt_num, event_id))

        succeeded_ids: List[str] = []
        retried: List[Dict[str, Any]] = []
        canceled_ids: List[str] = []
        san = get_cached_sanitizer()

        for sub, attempt_num, event_id in candidates:
            ok: bool
            reason: Optional[str]
            # Invoke pluggable PSP charge outside self._lock (fail-closed if unconfigured).
            if charge_fn is None:
                ok, reason = False, "Live payment processor not configured"
            else:
                try:
                    ok, reason = charge_fn(sub, attempt_num)
                except Exception as exc:
                    ok, reason = False, f"Payment processor error ({type(exc).__name__})"
            safe_reason = (
                (san.sanitize_metadata(reason) or "Payment declined")[:240]
                if not ok and reason
                else (None if ok else "Payment declined")
            )

            # Record idempotently so retries/restarts can never double-charge the user.
            self.record_payment(
                PaymentCreateRequest(
                    subscription_id=sub.subscription_id,
                    org_id=sub.org_id,
                    country_code=sub.country_code,
                    amount_cents=sub.total_with_tax_minor,
                    currency=sub.currency,
                    tax_inclusive=True,
                    override_tax_amount_minor=sub.tax_amount_minor,
                    status=PaymentStatus.SUCCEEDED if ok else PaymentStatus.FAILED,
                    provider=sub.provider,
                    external_event_id=event_id,
                    masked_payment_method=sub.masked_payment_method,
                    failure_reason=safe_reason,
                ),
                seller_country_code=seller_country_code,
            )

            action_name = ""
            audit_target = ""
            with self._lock:
                current = self._subscriptions.get(sub.subscription_id)
                if current is None or current.status == SubscriptionStatus.CANCELED:
                    action_name = "trial_autocharge_concurrent_cancel"
                    audit_target = f"{sub.subscription_id}:attempt={attempt_num}:ok={ok}"
                elif ok:
                    period_days = 365 if current.billing_cycle == "annual" else 30
                    period_end = eval_now + timedelta(days=period_days)
                    self._subscriptions[sub.subscription_id] = current.model_copy(
                        update={
                            "status": SubscriptionStatus.ACTIVE,
                            "payment_confirmed": True,
                            "payment_confirmed_at": eval_now,
                            "payment_confirmation_event_id": event_id[:128],
                            "payment_confirmation_provider": current.provider,
                            "payment_attempts": attempt_num,
                            "last_payment_attempt_at": eval_now,
                            "last_payment_failure_reason": None,
                            "current_period_start": eval_now,
                            "current_period_end": period_end,
                            "next_charge_at": period_end,
                            "updated_at": eval_now,
                        }
                    )
                    succeeded_ids.append(sub.subscription_id)
                    action_name = "trial_autocharge_succeeded"
                    audit_target = f"{sub.subscription_id}:attempt={attempt_num}"
                elif attempt_num >= MAX_TRIAL_PAYMENT_ATTEMPTS:
                    self._subscriptions[sub.subscription_id] = current.model_copy(
                        update={
                            "status": SubscriptionStatus.CANCELED,
                            "payment_attempts": attempt_num,
                            "last_payment_attempt_at": eval_now,
                            "last_payment_failure_reason": safe_reason,
                            "auto_renew": False,
                            "cancel_at_period_end": True,
                            "canceled_at": eval_now,
                            "next_charge_at": None,
                            "cancellation_reason": "payment_failed_after_3_attempts",
                            "updated_at": eval_now,
                        }
                    )
                    canceled_ids.append(sub.subscription_id)
                    action_name = "trial_autocharge_canceled_after_3_failures"
                    audit_target = (
                        f"{sub.subscription_id}:attempt={attempt_num}/{MAX_TRIAL_PAYMENT_ATTEMPTS}"
                    )
                else:
                    trial_end = current.trial_ends_at or eval_now
                    if trial_end.tzinfo is None:
                        trial_end = trial_end.replace(tzinfo=timezone.utc)
                    next_offset_hours = TRIAL_DUNNING_RETRY_OFFSETS_HOURS[attempt_num]
                    next_retry_at = trial_end + timedelta(hours=next_offset_hours)
                    self._subscriptions[sub.subscription_id] = current.model_copy(
                        update={
                            "status": SubscriptionStatus.PAST_DUE,
                            "payment_attempts": attempt_num,
                            "last_payment_attempt_at": eval_now,
                            "last_payment_failure_reason": safe_reason,
                            "next_charge_at": next_retry_at,
                            "updated_at": eval_now,
                        }
                    )
                    retried.append(
                        {
                            "subscription_id": sub.subscription_id,
                            "attempt": attempt_num,
                            "next_retry_at": next_retry_at.isoformat(),
                            "retry_offset_hours": next_offset_hours,
                        }
                    )
                    action_name = "trial_autocharge_failed_retry_scheduled"
                    audit_target = (
                        f"{sub.subscription_id}:attempt={attempt_num}/{MAX_TRIAL_PAYMENT_ATTEMPTS}:"
                        f"next_offset_h={next_offset_hours}"
                    )

            if action_name:
                self.record_audit(
                    actor_user_id="system-billing",
                    actor_email="billing@system",
                    action=action_name,
                    target=audit_target,
                )

        return {
            "evaluated_at": eval_now.isoformat(),
            "processed": len(candidates),
            "succeeded": succeeded_ids,
            "retried": retried,
            "canceled": canceled_ids,
            "skipped": skipped,
            "retry_schedule_hours": list(TRIAL_DUNNING_RETRY_OFFSETS_HOURS),
        }

    def list_subscriptions(
        self, *, status: Optional[SubscriptionStatus] = None
    ) -> List[SubscriptionRecord]:
        with self._lock:
            items = list(self._subscriptions.values())
        if status is not None:
            items = [s for s in items if s.status == status]
        return sorted(items, key=lambda s: s.updated_at, reverse=True)

    def _is_sub_active_or_trialing_unlocked(self, sub: SubscriptionRecord) -> bool:
        if not sub.payment_confirmed:
            return False
        if sub.status == SubscriptionStatus.PENDING_PAYMENT:
            return False
        now = datetime.now(timezone.utc)
        if sub.status == SubscriptionStatus.ACTIVE:
            if sub.current_period_end is None:
                return True
            end_dt = sub.current_period_end
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
            return end_dt > now
        if sub.status == SubscriptionStatus.TRIALING and sub.trial_days > 0:
            if sub.trial_ends_at is None:
                return True
            end_dt = sub.trial_ends_at
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
            return end_dt > now
        return False

    def list_subscription_members(
        self, subscription_id: str, *, owner_user_id: str
    ) -> Tuple[SubscriptionRecord, List[SubscriptionMemberRecord]]:
        with self._lock:
            sub = self._subscriptions.get(subscription_id)
            if sub is None or sub.owner_user_id != owner_user_id:
                raise SubscriptionMemberError(404, "Subscription not found for this account.")
            members = list(self._subscription_members.get(subscription_id, []))
            return sub, members

    def add_subscription_member(
        self,
        subscription_id: str,
        *,
        owner_user_id: str,
        owner_email: Optional[str],
        email: str,
        display_name: Optional[str] = None,
    ) -> Tuple[SubscriptionMemberRecord, int, int]:
        norm_email = email.strip().lower()
        norm_owner_email = (owner_email or "").strip().lower()
        san = get_cached_sanitizer()
        safe_name = san.sanitize_metadata(display_name) if display_name else None
        with self._lock:
            sub = self._subscriptions.get(subscription_id)
            if sub is None or sub.owner_user_id != owner_user_id:
                raise SubscriptionMemberError(404, "Subscription not found for this account.")
            if sub.plan_tier != "business":
                raise SubscriptionMemberError(
                    400, "Only Business subscriptions support adding team users."
                )
            if not self._is_sub_active_or_trialing_unlocked(sub):
                raise SubscriptionMemberError(
                    409, "An active or trialing Business subscription is required to add users."
                )
            if norm_owner_email and norm_email == norm_owner_email:
                raise SubscriptionMemberError(
                    422, "You are already the Business subscription admin."
                )
            members = self._subscription_members.setdefault(subscription_id, [])
            if any(m.email == norm_email for m in members):
                raise SubscriptionMemberError(
                    409, "This user email is already added to this Business subscription."
                )
            if len(members) >= sub.max_member_users:
                total_allowed = sub.max_member_users + 1
                raise SubscriptionMemberError(
                    409,
                    f"Business user limit reached ({total_allowed} total users incl. admin: "
                    f"max {sub.max_member_users} added users).",
                )
            member = SubscriptionMemberRecord(
                member_id=f"mem-{uuid.uuid4().hex[:10]}",
                subscription_id=subscription_id,
                email=norm_email,
                display_name=safe_name or None,
                role="member",
                added_by_user_id=owner_user_id,
            )
            members.append(member)
            updated_sub = sub.model_copy(
                update={"members_count": len(members), "updated_at": datetime.now(timezone.utc)}
            )
            self._subscriptions[subscription_id] = updated_sub
            return member, updated_sub.max_member_users, len(members)

    def remove_subscription_member(
        self, subscription_id: str, member_id: str, *, owner_user_id: str
    ) -> Tuple[SubscriptionMemberRecord, int, int]:
        with self._lock:
            sub = self._subscriptions.get(subscription_id)
            if sub is None or sub.owner_user_id != owner_user_id:
                raise SubscriptionMemberError(404, "Subscription not found for this account.")
            members = self._subscription_members.get(subscription_id, [])
            idx = next((i for i, m in enumerate(members) if m.member_id == member_id), -1)
            if idx == -1:
                raise SubscriptionMemberError(404, "Member not found on this subscription.")
            removed = members.pop(idx)
            updated_sub = sub.model_copy(
                update={"members_count": len(members), "updated_at": datetime.now(timezone.utc)}
            )
            self._subscriptions[subscription_id] = updated_sub
            return removed, updated_sub.max_member_users, len(members)

    def list_member_subscriptions(self, member_email: Optional[str]) -> List[SubscriptionRecord]:
        norm_email = (member_email or "").strip().lower()
        if not norm_email:
            return []
        with self._lock:
            matches: List[SubscriptionRecord] = []
            for sub_id, sub in self._subscriptions.items():
                if sub.plan_tier != "business" or not self._is_sub_active_or_trialing_unlocked(sub):
                    continue
                if any(m.email == norm_email for m in self._subscription_members.get(sub_id, [])):
                    matches.append(sub)
        return sorted(matches, key=lambda s: s.updated_at, reverse=True)

    def record_payment(
        self, req: PaymentCreateRequest, *, seller_country_code: str = "US"
    ) -> Tuple[PaymentRecord, bool]:
        """Records a payment idempotently by external_event_id. Returns (record, created_bool)."""
        san = get_cached_sanitizer()
        profile = get_country_tax_profile(req.country_code)

        if req.tax_inclusive:
            total_minor = req.amount_cents
            tax_minor = (
                min(req.override_tax_amount_minor, total_minor)
                if req.override_tax_amount_minor is not None
                else 0
            )
            subtotal_minor = total_minor - tax_minor
            eff_bps = (
                round((tax_minor / subtotal_minor) * 10_000)
                if subtotal_minor > 0 and tax_minor > 0
                else 0
            )
            tax_data: Dict[str, Any] = {
                "country_code": profile.country_code,
                "currency": profile.currency,
                "minor_unit_exponent": profile.minor_unit_exponent,
                "tax_name": profile.tax_name,
                "effective_tax_rate_bps": eff_bps,
                "effective_tax_rate_pct": round(eff_bps / 100.0, 2),
                "subtotal_minor": subtotal_minor,
                "tax_amount_minor": tax_minor,
                "total_minor": total_minor,
                "reverse_charge_applied": False,
                "tax_note": "Tax-inclusive provider invoice amount; no extra tax added.",
            }
        else:
            tax_data = calculate_tax(
                subtotal_minor=req.amount_cents,
                country_code=req.country_code,
                seller_country_code=seller_country_code,
                customer_tax_id=req.customer_tax_id,
                is_b2b=req.is_b2b,
                tax_rate_override_bps=req.tax_rate_override_bps,
            )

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
                country_code=tax_data["country_code"],
                amount_cents=req.amount_cents,
                subtotal_minor=tax_data["subtotal_minor"],
                currency=tax_data["currency"],
                minor_unit_exponent=tax_data["minor_unit_exponent"],
                tax_name=tax_data["tax_name"],
                tax_rate_bps=tax_data["effective_tax_rate_bps"],
                tax_rate_pct=tax_data["effective_tax_rate_pct"],
                tax_amount_minor=tax_data["tax_amount_minor"],
                total_minor=tax_data["total_minor"],
                reverse_charge_applied=tax_data["reverse_charge_applied"],
                customer_tax_id=req.customer_tax_id,
                tax_note=tax_data["tax_note"],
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

    def billing_summary(self, *, default_currency: str = "USD") -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        soon = now + timedelta(days=7)
        with self._lock:
            subs = list(self._subscriptions.values())
            payments = list(self._payments)

        totals_by_currency: Dict[str, Dict[str, Any]] = {}

        def _bucket(cur: str, exponent: int) -> Dict[str, Any]:
            if cur not in totals_by_currency:
                totals_by_currency[cur] = {
                    "currency": cur,
                    "minor_unit_exponent": exponent,
                    "mrr_subtotal_minor": 0,
                    "mrr_tax_minor": 0,
                    "mrr_total_minor": 0,
                    "arr_total_minor": 0,
                    "collected_subtotal_minor": 0,
                    "collected_tax_minor": 0,
                    "collected_total_minor": 0,
                    "refunded_minor": 0,
                    "subscriptions_active": 0,
                    "payments_count": 0,
                }
            return totals_by_currency[cur]

        for s in subs:
            if s.status == SubscriptionStatus.ACTIVE:
                b = _bucket(s.currency, s.minor_unit_exponent)
                b["mrr_subtotal_minor"] += s.subtotal_minor or s.monthly_amount_cents
                b["mrr_tax_minor"] += s.tax_amount_minor
                b["mrr_total_minor"] += s.total_with_tax_minor or s.monthly_amount_cents
                b["arr_total_minor"] = b["mrr_total_minor"] * 12
                b["subscriptions_active"] += 1

        for p in payments:
            b = _bucket(p.currency, p.minor_unit_exponent)
            b["payments_count"] += 1
            if p.status == PaymentStatus.SUCCEEDED:
                b["collected_subtotal_minor"] += p.subtotal_minor or p.amount_cents
                b["collected_tax_minor"] += p.tax_amount_minor
                b["collected_total_minor"] += p.total_minor or p.amount_cents
            elif p.status == PaymentStatus.REFUNDED:
                b["refunded_minor"] += p.total_minor or p.amount_cents

        currencies = sorted(totals_by_currency.keys())
        primary_currency = (
            currencies[0]
            if len(currencies) == 1
            else (default_currency if default_currency in totals_by_currency else default_currency)
        )
        primary = totals_by_currency.get(
            primary_currency,
            {
                "minor_unit_exponent": 2,
                "mrr_subtotal_minor": 0,
                "mrr_tax_minor": 0,
                "mrr_total_minor": 0,
                "arr_total_minor": 0,
                "collected_subtotal_minor": 0,
                "collected_tax_minor": 0,
                "collected_total_minor": 0,
                "refunded_minor": 0,
            },
        )

        expiring_soon = [
            s.subscription_id
            for s in subs
            if s.status == SubscriptionStatus.ACTIVE
            and s.current_period_end is not None
            and now <= s.current_period_end <= soon
        ]
        past_due_subs = [s.subscription_id for s in subs if s.status == SubscriptionStatus.PAST_DUE]
        failed_payments = [p for p in payments if p.status == PaymentStatus.FAILED]

        return {
            "mrr_cents": primary["mrr_subtotal_minor"],
            "arr_cents": primary["mrr_subtotal_minor"] * 12,
            "mrr_tax_minor": primary["mrr_tax_minor"],
            "mrr_total_minor": primary["mrr_total_minor"],
            "collected_revenue_cents": primary["collected_total_minor"],
            "collected_tax_minor": primary["collected_tax_minor"],
            "refunded_cents": primary["refunded_minor"],
            "currency": primary_currency,
            "minor_unit_exponent": primary["minor_unit_exponent"],
            "multi_currency": len(currencies) > 1,
            "totals_by_currency": totals_by_currency,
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
