"""Tests for Day-8 auto-charge, 8h/24h/48h dunning retries, and Day-9 cancel after 3 failures."""

from datetime import datetime, timedelta, timezone
from typing import List, Tuple

import httpx
import pytest

from app.admin.alerts import get_alert_engine
from app.admin.catalog import build_public_quote
from app.admin.models import SubscriptionCreateRequest, SubscriptionStatus
from app.admin.store import AdminOperationsStore
from app.core.pricing import PLAN_CATALOG
from app.main import app


def _make_trial_sub(
    store: AdminOperationsStore, *, org_id: str, owner_user_id: str, trial_end: datetime
):
    return store.create_subscription(
        SubscriptionCreateRequest(
            org_id=org_id,
            org_name=f"Org {org_id}",
            plan_tier="individual",
            status=SubscriptionStatus.TRIALING,
            country_code="US",
            monthly_amount_cents=1900,
            seats=1,
            provider="stripe",
            platform="both",
            billing_cycle="monthly",
            owner_user_id=owner_user_id,
            card_brand="visa",
            card_last4="4242",
            trial_days=7,
            trial_start_at=trial_end - timedelta(days=7),
            trial_ends_at=trial_end,
            next_charge_at=trial_end + timedelta(hours=8),
            auto_renew=True,
        )
    )


def test_copy_uses_cancel_before_day_7():
    for tier_id, meta in PLAN_CATALOG.items():
        joined = " ".join(meta["features"]).lower()
        assert "before day 7" in joined, tier_id
        assert "before day 8" not in joined, tier_id
    q = build_public_quote(plan_tier="business", country_code="US", seats=1, card_brand="visa")
    assert "cancel anytime before day 7" in q["trial_disclosure"].lower()
    assert "8h, 24h, and 48h" in q["trial_disclosure"]
    assert q["retry_schedule_hours"] == [8, 24, 48]


def test_canceled_before_day_7_is_never_charged():
    store = AdminOperationsStore()
    trial_end = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    sub = _make_trial_sub(
        store, org_id="cancel-early", owner_user_id="u-cancel", trial_end=trial_end
    )
    store.cancel_subscription(sub.subscription_id, owner_user_id="u-cancel")

    calls: List[int] = []

    def charge_fn(_s, attempt: int) -> Tuple[bool, None]:
        calls.append(attempt)
        return True, None

    res = store.process_due_trial_charges(now=trial_end + timedelta(hours=72), charge_fn=charge_fn)
    assert calls == []
    assert res["processed"] == 0
    assert store.get_subscription(sub.subscription_id).status == SubscriptionStatus.CANCELED


def test_succeeds_on_first_try_day_8_and_never_retries():
    store = AdminOperationsStore()
    trial_end = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    sub = _make_trial_sub(store, org_id="ok-first", owner_user_id="u-ok1", trial_end=trial_end)

    calls: List[int] = []

    def charge_fn(_s, attempt: int) -> Tuple[bool, None]:
        calls.append(attempt)
        return True, None

    # Before +8h -> skipped
    r0 = store.process_due_trial_charges(
        now=trial_end + timedelta(hours=7, minutes=59), charge_fn=charge_fn
    )
    assert r0["processed"] == 0 and calls == []

    # Exactly +8h -> Attempt 1 succeeds -> ACTIVE
    r1 = store.process_due_trial_charges(now=trial_end + timedelta(hours=8), charge_fn=charge_fn)
    assert r1["succeeded"] == [sub.subscription_id]
    assert calls == [1]
    updated = store.get_subscription(sub.subscription_id)
    assert updated.status == SubscriptionStatus.ACTIVE
    assert updated.payment_confirmed is True
    assert updated.payment_confirmed_at is not None
    assert updated.payment_attempts == 1

    # Running at +24h and +48h MUST NOT charge again!
    r2 = store.process_due_trial_charges(now=trial_end + timedelta(hours=24), charge_fn=charge_fn)
    r3 = store.process_due_trial_charges(now=trial_end + timedelta(hours=48), charge_fn=charge_fn)
    assert r2["processed"] == 0 and r3["processed"] == 0 and calls == [1]


def test_succeeds_on_second_retry_at_24h_and_stops():
    store = AdminOperationsStore()
    trial_end = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    sub = _make_trial_sub(store, org_id="ok-second", owner_user_id="u-ok2", trial_end=trial_end)

    calls: List[int] = []

    def charge_fn(_s, attempt: int):
        calls.append(attempt)
        return (False, "Insufficient funds") if attempt == 1 else (True, None)

    r1 = store.process_due_trial_charges(now=trial_end + timedelta(hours=8), charge_fn=charge_fn)
    assert len(r1["retried"]) == 1
    assert r1["retried"][0]["retry_offset_hours"] == 24
    s1 = store.get_subscription(sub.subscription_id)
    assert s1.status == SubscriptionStatus.PAST_DUE and s1.payment_attempts == 1
    assert s1.next_charge_at == trial_end + timedelta(hours=24)

    # Too early for retry 2 (+23h59m)
    r_wait = store.process_due_trial_charges(
        now=trial_end + timedelta(hours=23, minutes=59), charge_fn=charge_fn
    )
    assert r_wait["processed"] == 0 and calls == [1]

    # Attempt 2 at +24h succeeds -> ACTIVE, no attempt 3 at +48h
    r2 = store.process_due_trial_charges(now=trial_end + timedelta(hours=24), charge_fn=charge_fn)
    assert r2["succeeded"] == [sub.subscription_id] and calls == [1, 2]
    r3 = store.process_due_trial_charges(now=trial_end + timedelta(hours=48), charge_fn=charge_fn)
    assert r3["processed"] == 0 and calls == [1, 2]


def test_fails_all_3_retries_at_8h_24h_48h_and_cancels_on_day_9():
    store = AdminOperationsStore()
    trial_end = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    sub = _make_trial_sub(store, org_id="fail-3x", owner_user_id="u-f3", trial_end=trial_end)

    calls: List[int] = []

    def always_fail(_s, attempt: int):
        calls.append(attempt)
        return False, "Card declined"

    # Attempt 1 (+8h, Day 8)
    r1 = store.process_due_trial_charges(now=trial_end + timedelta(hours=8), charge_fn=always_fail)
    assert len(r1["retried"]) == 1 and r1["retried"][0]["retry_offset_hours"] == 24

    # Attempt 2 (+24h)
    r2 = store.process_due_trial_charges(now=trial_end + timedelta(hours=24), charge_fn=always_fail)
    assert len(r2["retried"]) == 1 and r2["retried"][0]["retry_offset_hours"] == 48
    assert store.get_subscription(sub.subscription_id).next_charge_at == trial_end + timedelta(
        hours=48
    )

    # Not yet +48h -> skipped
    r_wait = store.process_due_trial_charges(
        now=trial_end + timedelta(hours=47), charge_fn=always_fail
    )
    assert r_wait["processed"] == 0 and calls == [1, 2]

    # Attempt 3 (+48h, Day 9) fails -> IMMEDIATELY CANCELED
    r3 = store.process_due_trial_charges(now=trial_end + timedelta(hours=48), charge_fn=always_fail)
    assert r3["canceled"] == [sub.subscription_id] and calls == [1, 2, 3]
    final = store.get_subscription(sub.subscription_id)
    assert final.status == SubscriptionStatus.CANCELED
    assert final.auto_renew is False
    assert final.next_charge_at is None
    assert final.cancellation_reason == "payment_failed_after_3_attempts"

    # No Attempt 4 ever runs
    r4 = store.process_due_trial_charges(now=trial_end + timedelta(hours=96), charge_fn=always_fail)
    assert r4["processed"] == 0 and calls == [1, 2, 3]

    # Default unconfigured charge_fn fails closed (never fakes success)
    sub2 = _make_trial_sub(store, org_id="no-psp", owner_user_id="u-nops", trial_end=trial_end)
    r_nops = store.process_due_trial_charges(now=trial_end + timedelta(hours=8))
    assert r_nops["retried"][0]["subscription_id"] == sub2.subscription_id
    assert store.get_subscription(sub2.subscription_id).status == SubscriptionStatus.PAST_DUE


@pytest.mark.asyncio
async def test_admin_process_due_trials_endpoint_rbac(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_alert_engine().reset()
    eng = {"x-mock-user-id": "d-eng", "x-mock-user-email": "eng@acme.test"}
    adm = {
        "x-mock-user-id": "d-adm",
        "x-mock-user-email": "adm@acme.test",
        "x-mock-user-role": "admin",
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    ) as c:
        assert (
            await c.post("/api/v1/admin/billing/process-due-trials", headers=eng)
        ).status_code == 403
        r = await c.post("/api/v1/admin/billing/process-due-trials", headers=adm)
        assert r.status_code == 200
        assert r.json()["retry_schedule_hours"] == [8, 24, 48]
