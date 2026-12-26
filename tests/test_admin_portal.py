"""Tests for Branch 57: Secure Web Admin Portal, RBAC, PCI-safe Billing, 24x7 Monitor & Alerts."""

import asyncio
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from pydantic import SecretStr

from app.admin.alerts import (
    AlertEngine,
    _is_safe_alert_webhook_url,
    get_alert_engine,
    verify_stripe_signature,
)
from app.admin.background import monitor_loop
from app.admin.models import PaymentCreateRequest, PaymentStatus, SubscriptionCreateRequest
from app.admin.monitor import PerformanceMonitor, get_performance_monitor, normalize_metric_path
from app.admin.store import AdminOperationsStore, get_admin_store
from app.core.config import get_settings
from app.main import app
from services.gateway.main import create_app as create_gateway_app


def test_pci_pan_rejection_and_stripe_hmac_verification():
    with pytest.raises(ValueError, match="Raw card numbers"):
        SubscriptionCreateRequest(
            org_id="org-1",
            org_name="Acme",
            masked_payment_method="4111 1111 1111 1111",
        )
    with pytest.raises(ValueError, match="Raw card numbers"):
        PaymentCreateRequest(
            org_id="org-1",
            amount_cents=1000,
            status=PaymentStatus.SUCCEEDED,
            failure_reason="Card 5555-4444-3333-2222 declined",
        )

    raw = b'{"id":"evt_1","type":"invoice.payment_succeeded"}'
    secret = "whsec_test_stripe_secret"
    now_ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{now_ts}.".encode() + raw, hashlib.sha256).hexdigest()
    assert verify_stripe_signature(raw, f"t={now_ts},v1={sig}", secret, now_ts=now_ts)[0] is True
    assert (
        verify_stripe_signature(raw, f"t={now_ts - 900},v1={sig}", secret, now_ts=now_ts)[0]
        is False
    )
    assert (
        verify_stripe_signature(raw, f"t={now_ts},v1={'0' * 64}", secret, now_ts=now_ts)[0] is False
    )

    # SSRF / allowlist guard for outbound alert webhook URLs
    assert (
        _is_safe_alert_webhook_url("https://hooks.slack.com/services/T/B/X", ["hooks.slack.com"])
        is True
    )
    assert (
        _is_safe_alert_webhook_url("http://hooks.slack.com/services/T/B/X", ["hooks.slack.com"])
        is False
    )
    assert (
        _is_safe_alert_webhook_url("https://user:pass@hooks.slack.com/T", ["hooks.slack.com"])
        is False
    )
    assert (
        _is_safe_alert_webhook_url("https://hooks.slack.com:8443/T", ["hooks.slack.com"]) is False
    )
    assert (
        _is_safe_alert_webhook_url("https://169.254.169.254/latest", ["169.254.169.254"]) is False
    )
    assert _is_safe_alert_webhook_url("https://evil.example.com/hook", ["hooks.slack.com"]) is False
    assert verify_stripe_signature(b"{}", "", secret)[0] is False
    assert verify_stripe_signature(b"{}", "badheader", secret)[0] is False
    assert verify_stripe_signature(b"{}", "t=notint,v1=abc", secret)[0] is False


@pytest.mark.asyncio
async def test_performance_monitor_and_24x7_alert_lifecycle():
    assert (
        normalize_metric_path("/api/v1/review/123e4567-e89b-12d3-a456-426614174000")
        == "/api/v1/review/{id}"
    )
    mon = PerformanceMonitor(max_samples=50)
    for _ in range(8):
        mon.record("POST", "/api/v1/review/submit", 201, 120.0)
    for _ in range(2):
        mon.record("POST", "/api/v1/review/submit", 500, 3500.0)
    snap = mon.snapshot(window_seconds=300)
    assert snap["total_requests"] == 10
    assert snap["error_rate_pct"] == 20.0
    assert snap["p95_latency_ms"] >= 2000.0

    store = AdminOperationsStore()
    store.create_subscription(
        SubscriptionCreateRequest(
            org_id="org-exp",
            org_name="Expiring Co",
            monthly_amount_cents=29900,
            current_period_end=datetime.now(timezone.utc) + timedelta(days=3),
        )
    )
    store.record_payment(
        PaymentCreateRequest(
            org_id="org-exp",
            amount_cents=29900,
            status=PaymentStatus.FAILED,
            external_event_id="evt-fail-1",
        )
    )
    # Duplicate event_id is idempotent
    _, created_dup = store.record_payment(
        PaymentCreateRequest(
            org_id="org-exp",
            amount_cents=29900,
            status=PaymentStatus.FAILED,
            external_event_id="evt-fail-1",
        )
    )
    assert created_dup is False

    eng = AlertEngine()
    alerts = await eng.evaluate_all(
        monitor=mon,
        store=store,
        circuit_breakers={"analytics-rules": {"state": "open", "service": "analytics-rules"}},
    )
    keys = {a.alert_key for a in alerts}
    assert "perf:high_error_rate" in keys
    assert "perf:high_p95_latency" in keys
    assert "billing:failed_payments" in keys
    assert "billing:expiring_subscriptions" in keys
    assert "infra:breaker_open:analytics-rules" in keys

    # Acknowledge & resolve lifecycle (resolved stays resolved on acknowledge)
    aid = alerts[0].alert_id
    assert eng.acknowledge(aid, "admin@co.local").status.value == "acknowledged"
    assert eng.resolve(aid).status.value == "resolved"
    assert eng.acknowledge(aid, "admin@co.local").status.value == "resolved"
    assert eng.acknowledge("alt-missing", "admin@co.local") is None
    assert eng.resolve("alt-missing") is None

    # Outbound webhook notification dispatch honors SSRF allowlist
    posted = []

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json=None):
            posted.append((url, json))
            return httpx.Response(200)

    settings = get_settings()
    orig_wh = settings.admin_alert_webhook_url
    try:
        settings.admin_alert_webhook_url = SecretStr("https://evil.example.com/hook")
        await eng._dispatch_notification(alerts[0], settings)
        assert posted == []
        settings.admin_alert_webhook_url = SecretStr("https://hooks.slack.com/services/T/B/X")
        monkeypatch_post = httpx.AsyncClient
        try:
            import app.admin.alerts as alerts_mod

            alerts_mod.httpx.AsyncClient = _FakeAsyncClient  # type: ignore[misc]
            await eng._dispatch_notification(alerts[0], settings)
            assert len(posted) == 1
            assert posted[0][0] == "https://hooks.slack.com/services/T/B/X"
        finally:
            alerts_mod.httpx.AsyncClient = monkeypatch_post  # type: ignore[misc]
    finally:
        settings.admin_alert_webhook_url = orig_wh

    # Background monitor loop exits cleanly on stop_event
    stop_ev = asyncio.Event()
    stop_ev.set()
    await monitor_loop(stop_ev)

    # Auto-resolve when conditions clear
    mon.reset()
    await eng.evaluate_all(monitor=mon, store=AdminOperationsStore(), circuit_breakers={})
    assert all(a.status.value == "resolved" for a in eng.list_alerts())


@pytest.mark.asyncio
async def test_admin_portal_rbac_ui_billing_and_stripe_webhook(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_performance_monitor().reset()
    get_alert_engine().reset()

    eng = {"x-mock-user-id": "adm-e1", "x-mock-user-email": "e@company.local"}
    rev = {
        "x-mock-user-id": "adm-r1",
        "x-mock-user-email": "r@company.local",
        "x-mock-user-role": "reviewer",
    }
    adm = {
        "x-mock-user-id": "adm-a1",
        "x-mock-user-email": "a@company.local",
        "x-mock-user-role": "admin",
    }

    settings = get_settings()
    orig_pe = settings.payments_enabled
    orig_sec = settings.stripe_webhook_secret
    try:
        settings.payments_enabled = False
        settings.stripe_webhook_secret = None
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as c:
            # Admin React UI assets strictly CSP-clean and no-store
            r_html = await c.get("/admin")
            assert r_html.status_code == 200 and "admin.js" in r_html.text
            assert 'id="root"' in r_html.text
            assert r_html.headers.get("cache-control") == "no-store"
            assert "script-src 'self'" in r_html.headers.get("content-security-policy", "")
            assert (await c.get("/static/react-app/assets/admin.js")).status_code == 200
            assert (await c.get("/static/react-app/assets/admin.css")).status_code == 200

            # Strict RBAC: engineer and reviewer denied 403
            for hdrs in (eng, rev):
                assert (await c.get("/api/v1/admin/overview", headers=hdrs)).status_code == 403
                assert (await c.get("/api/v1/admin/subscriptions", headers=hdrs)).status_code == 403
                assert (await c.get("/api/v1/admin/payments", headers=hdrs)).status_code == 403
                assert (await c.get("/api/v1/admin/alerts", headers=hdrs)).status_code == 403
                assert (await c.get("/api/v1/admin/audit-logs", headers=hdrs)).status_code == 403

            # Admin full workflow + Cache-Control: no-store
            r_sub = await c.post(
                "/api/v1/admin/subscriptions",
                json={
                    "org_id": "acme-co",
                    "org_name": "Acme Corp",
                    "plan_tier": "enterprise_vpc",
                    "monthly_amount_cents": 199900,
                    "seats": 50,
                    "masked_payment_method": "Invoice Net-30",
                },
                headers=adm,
            )
            assert r_sub.status_code == 201
            assert r_sub.headers["cache-control"] == "no-store"
            sid = r_sub.json()["subscription_id"]

            r_upd = await c.put(
                f"/api/v1/admin/subscriptions/{sid}/status",
                json={"status": "past_due"},
                headers=adm,
            )
            assert r_upd.status_code == 200 and r_upd.json()["status"] == "past_due"

            r_pay = await c.post(
                "/api/v1/admin/payments",
                json={"org_id": "acme-co", "amount_cents": 199900, "status": "failed"},
                headers=adm,
            )
            assert r_pay.status_code == 201

            r_ov = await c.get("/api/v1/admin/overview", headers=adm)
            assert r_ov.status_code == 200
            ov = r_ov.json()
            assert ov["billing"]["payments_failed"] >= 1
            assert len(ov["active_alerts"]) >= 1
            assert len(ov["recent_audit"]) >= 3

            # Additional admin endpoints + 404 handling
            assert (await c.get("/api/v1/admin/performance", headers=adm)).status_code == 200
            r_alerts = await c.get("/api/v1/admin/alerts", headers=adm)
            assert r_alerts.status_code == 200 and len(r_alerts.json()) >= 1
            alert_id = r_alerts.json()[0]["alert_id"]
            assert (
                await c.post(f"/api/v1/admin/alerts/{alert_id}/acknowledge", headers=adm)
            ).status_code == 200
            assert (
                await c.post(f"/api/v1/admin/alerts/{alert_id}/resolve", headers=adm)
            ).status_code == 200
            assert (
                await c.post("/api/v1/admin/alerts/alt-nope/acknowledge", headers=adm)
            ).status_code == 404
            assert (
                await c.post("/api/v1/admin/alerts/alt-nope/resolve", headers=adm)
            ).status_code == 404
            assert (
                await c.put(
                    "/api/v1/admin/subscriptions/sub-nope/status",
                    json={"status": "canceled"},
                    headers=adm,
                )
            ).status_code == 404
            assert (await c.get("/api/v1/admin/audit-logs", headers=adm)).status_code == 200

            # Fail-closed Stripe webhook when disabled
            assert (await c.post("/api/v1/admin/webhooks/stripe", content=b"{}")).status_code == 503

            # Enabled Stripe webhook validates HMAC + idempotency + bad payloads + normalization
            settings.payments_enabled = True
            settings.stripe_webhook_secret = SecretStr("whsec_live_test_12345")
            payload = json.dumps(
                {
                    "id": "evt_stripe_101",
                    "type": "invoice.payment_succeeded",
                    "data": {
                        "object": {
                            "id": "inv_101",
                            "customer": "cus:acme/bad",
                            "amount_paid": 29900,
                            "currency": "usd",
                        }
                    },
                }
            ).encode("utf-8")
            assert (
                await c.post(
                    "/api/v1/admin/webhooks/stripe",
                    content=payload,
                    headers={"stripe-signature": "t=1,v1=bad"},
                )
            ).status_code == 401

            ts = int(time.time())
            good_sig = hmac.new(
                b"whsec_live_test_12345",
                f"{ts}.".encode("ascii") + payload,
                hashlib.sha256,
            ).hexdigest()
            r_wh1 = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=payload,
                headers={"stripe-signature": f"t={ts},v1={good_sig}"},
            )
            assert r_wh1.status_code == 200 and r_wh1.json()["status"] == "processed"
            r_wh2 = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=payload,
                headers={"stripe-signature": f"t={ts},v1={good_sig}"},
            )
            assert r_wh2.status_code == 200 and r_wh2.json()["status"] == "duplicate"
            assert len(get_admin_store().list_payments()) >= 2

            bad_json = b"{not-json"
            bad_sig = hmac.new(
                b"whsec_live_test_12345",
                f"{ts}.".encode("ascii") + bad_json,
                hashlib.sha256,
            ).hexdigest()
            assert (
                await c.post(
                    "/api/v1/admin/webhooks/stripe",
                    content=bad_json,
                    headers={"stripe-signature": f"t={ts},v1={bad_sig}"},
                )
            ).status_code == 400

            ignored = b'{"id":"evt_ign","type":"customer.created","data":{}}'
            ign_sig = hmac.new(
                b"whsec_live_test_12345",
                f"{ts}.".encode("ascii") + ignored,
                hashlib.sha256,
            ).hexdigest()
            r_ign = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=ignored,
                headers={"stripe-signature": f"t={ts},v1={ign_sig}"},
            )
            assert r_ign.status_code == 200 and r_ign.json()["status"] == "ignored"

            # Gateway microservice also exposes /admin with strict Role.ADMIN RBAC
            gw_app = create_gateway_app()
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gw_app), base_url="http://localhost:8080"
            ) as gwc:
                r_gw_html = await gwc.get("/admin")
                assert r_gw_html.status_code == 200
                assert r_gw_html.headers.get("cache-control") == "no-store"
                assert (await gwc.get("/api/v1/admin/overview", headers=eng)).status_code == 403
                assert (await gwc.get("/api/v1/admin/overview", headers=adm)).status_code == 200
    finally:
        settings.payments_enabled = orig_pe
        settings.stripe_webhook_secret = orig_sec
        get_performance_monitor().reset()
        get_alert_engine().reset()
