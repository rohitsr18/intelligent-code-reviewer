"""Tests enforcing fail-closed lock until gateway payment confirmation + immediate unlock & email."""

import hashlib
import hmac
import json
import time
from typing import Any, Dict, List

import httpx
import pytest
from pydantic import SecretStr

from app.admin.alerts import get_alert_engine
from app.admin.notifications import (
    build_payment_confirmed_email,
    get_notification_ledger,
)
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import (
    USER_CSRF_HEADER,
    CustomerAuthStore,
    get_customer_auth_store,
)
from app.core.config import get_settings
from app.main import app
from services.billing_tax.main import create_app as create_billing_app


def _sign_stripe(payload: bytes, secret: str) -> str:
    ts = int(time.time())
    sig = hmac.new(
        secret.encode("utf-8"), f"{ts}.".encode("ascii") + payload, hashlib.sha256
    ).hexdigest()
    return f"t={ts},v1={sig}"


def _setup_env(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[CustomerAuthStore, AdminOperationsStore, str]:
    auth_store = CustomerAuthStore()
    ops_store = AdminOperationsStore()
    secret = "whsec_confirm_unlock_test"
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("SUBSCRIPTION_ENFORCEMENT_ENABLED", "true")
    monkeypatch.setenv("PAYMENTS_ENABLED", "true")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", secret)
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "billing@codeclap.dev")
    get_settings.cache_clear()
    get_alert_engine().reset()
    get_notification_ledger().reset()

    app.dependency_overrides[get_customer_auth_store] = lambda: auth_store
    app.dependency_overrides[get_admin_store] = lambda: ops_store
    monkeypatch.setattr("app.api.v1.public_site.get_customer_auth_store", lambda: auth_store)
    monkeypatch.setattr("app.api.v1.admin.get_customer_auth_store", lambda: auth_store)
    monkeypatch.setattr("app.auth.subscription_gate.get_customer_auth_store", lambda: auth_store)
    monkeypatch.setattr("app.auth.subscription_gate.get_admin_store", lambda: ops_store)
    return auth_store, ops_store, secret


def _teardown() -> None:
    app.dependency_overrides.clear()
    get_settings.cache_clear()
    get_notification_ledger().reset()


@pytest.mark.asyncio
async def test_gateway_confirmation_unlocks_immediately_and_sends_email(monkeypatch):
    _auth_store, ops_store, secret = _setup_env(monkeypatch)
    sent_messages: List[Any] = []

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: int = 10) -> None:
            self.host = host
            self.port = port

        def __enter__(self) -> "FakeSMTP":
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def starttls(self, context: Any = None) -> None:
            return None

        def login(self, user: str, pw: str) -> None:
            return None

        def send_message(self, msg: Any) -> None:
            sent_messages.append(msg)

    monkeypatch.setattr("app.admin.notifications.smtplib.SMTP", FakeSMTP)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            reg = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Gateway User",
                    "email": "buyer@example.com",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg.status_code == 201
            csrf = reg.json()["csrf_token"]

            sub_resp = await c.post(
                "/api/v1/public/subscribe",
                headers={USER_CSRF_HEADER: csrf},
                json={
                    "contact_email": "buyer@example.com",
                    "plan_tier": "individual",
                    "country_code": "US",
                    "billing_cycle": "monthly",
                    "card_brand": "visa",
                    "accepted_terms": True,
                    "accepted_trial_terms": True,
                },
            )
            assert sub_resp.status_code == 201, sub_resp.text
            sub_data = sub_resp.json()
            sub_id = sub_data["subscription_id"]
            total_minor = sub_data["total_minor"]
            currency = sub_data["currency"]

            assert sub_data["subscription_status"] == "pending_payment"
            assert sub_data["payment_confirmed"] is False
            assert sub_data["download_ready"] is False
            assert sub_data["allowed_downloads"] == []

            # Downloads are open even before confirmation (with zero tenant leak);
            # full CodeClap service & entitlement MUST stay locked until gateway confirmation.
            r_models_locked = await c.get("/api/v1/review/models")
            assert r_models_locked.status_code == 402
            assert r_models_locked.json()["detail"]["code"] == "PAYMENT_PENDING"
            r_dl_mac_pub = await c.get("/api/v1/public/downloads/macos")
            assert r_dl_mac_pub.status_code == 200
            assert sub_id.encode("utf-8") not in r_dl_mac_pub.content
            assert (await c.get("/api/v1/public/downloads/windows")).status_code == 200
            ent_locked = (await c.get("/api/v1/public/account/entitlement")).json()
            assert ent_locked["has_active_subscription"] is False
            assert ent_locked["access_code"] == "PAYMENT_PENDING"

            # Forged webhook signature -> 401, stays locked, 0 emails
            bad_payload = json.dumps(
                {
                    "id": "evt_forged",
                    "type": "invoice.payment_succeeded",
                    "data": {
                        "object": {
                            "id": "inv_forged",
                            "metadata": {"subscription_id": sub_id},
                            "amount_paid": total_minor,
                            "currency": currency.lower(),
                        }
                    },
                }
            ).encode("utf-8")
            assert (
                await c.post(
                    "/api/v1/admin/webhooks/stripe",
                    content=bad_payload,
                    headers={"stripe-signature": "t=1,v1=invalid"},
                )
            ).status_code == 401
            assert (await c.get("/api/v1/review/models")).status_code == 402
            assert len(sent_messages) == 0

            # Unpaid checkout.session.completed -> stays locked, 0 emails
            unpaid_payload = json.dumps(
                {
                    "id": "evt_unpaid_cs",
                    "type": "checkout.session.completed",
                    "data": {
                        "object": {
                            "id": "cs_1",
                            "payment_status": "unpaid",
                            "client_reference_id": sub_id,
                            "amount_total": total_minor,
                            "currency": currency.lower(),
                        }
                    },
                }
            ).encode("utf-8")
            r_unpaid = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=unpaid_payload,
                headers={"stripe-signature": _sign_stripe(unpaid_payload, secret)},
            )
            assert r_unpaid.status_code == 200
            assert r_unpaid.json()["subscription_unlocked"] is False
            assert (await c.get("/api/v1/review/models")).status_code == 402
            assert len(sent_messages) == 0

            # Zero-dollar / underpaid webhook -> rejected_mismatch, stays locked, 0 emails
            for evt_id, bad_amt, bad_cur in (
                ("evt_zero", 0, currency),
                ("evt_short", max(0, total_minor - 1), currency),
                ("evt_cur", total_minor, "EUR"),
            ):
                p = json.dumps(
                    {
                        "id": evt_id,
                        "type": "invoice.payment_succeeded",
                        "data": {
                            "object": {
                                "id": f"inv_{evt_id}",
                                "metadata": {"subscription_id": sub_id},
                                "amount_paid": bad_amt,
                                "currency": bad_cur.lower(),
                            }
                        },
                    }
                ).encode("utf-8")
                rm = await c.post(
                    "/api/v1/admin/webhooks/stripe",
                    content=p,
                    headers={"stripe-signature": _sign_stripe(p, secret)},
                )
                assert rm.status_code == 200
                assert rm.json()["status"] == "rejected_mismatch"
                assert rm.json()["subscription_unlocked"] is False
                assert (await c.get("/api/v1/review/models")).status_code == 402
                assert len(sent_messages) == 0

            # Failed payment event -> stays locked, 0 emails
            fail_payload = json.dumps(
                {
                    "id": "evt_fail_1",
                    "type": "invoice.payment_failed",
                    "data": {
                        "object": {
                            "id": "inv_fail_1",
                            "metadata": {"subscription_id": sub_id},
                            "amount_due": total_minor,
                            "currency": currency.lower(),
                        }
                    },
                }
            ).encode("utf-8")
            rf = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=fail_payload,
                headers={"stripe-signature": _sign_stripe(fail_payload, secret)},
            )
            assert rf.status_code == 200 and rf.json()["subscription_unlocked"] is False
            assert (await c.get("/api/v1/review/models")).status_code == 402
            assert len(sent_messages) == 0

            # Admin manual override to active MUST be blocked (409) before confirmation
            r_adm = await c.put(
                f"/api/v1/admin/subscriptions/{sub_id}/status",
                json={"status": "active"},
                headers={"x-mock-user-id": "adm-1", "x-mock-user-email": "admin@codeclap.dev"},
            )
            assert r_adm.status_code in (401, 403, 409)

            # Confirmed payment webhook -> IMMEDIATELY unlocks EVERYTHING & sends 1 email!
            ok_payload = json.dumps(
                {
                    "id": "evt_paid_ok_1",
                    "type": "invoice.payment_succeeded",
                    "data": {
                        "object": {
                            "id": "inv_ok_1",
                            "subscription": "sub_stripe_ext_1",
                            "metadata": {"subscription_id": sub_id},
                            "amount_paid": total_minor,
                            "currency": currency.lower(),
                        }
                    },
                }
            ).encode("utf-8")
            rok = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=ok_payload,
                headers={"stripe-signature": _sign_stripe(ok_payload, secret)},
            )
            assert rok.status_code == 200
            body = rok.json()
            assert body["status"] == "processed"
            assert body["subscription_unlocked"] is True
            assert body["email_notified"] is True
            assert body["email_status"] == "sent"

            # Verify immediate unlock on reviewer API + macOS + Windows + entitlement
            assert (await c.get("/api/v1/review/models")).status_code == 200
            assert (await c.get("/api/v1/public/downloads/macos")).status_code == 200
            assert (await c.get("/api/v1/public/downloads/windows")).status_code == 200
            ent_ok = (await c.get("/api/v1/public/account/entitlement")).json()
            assert ent_ok["has_active_subscription"] is True
            assert ent_ok["access_code"] == "ACTIVE"
            assert ent_ok["subscriptions"][0]["payment_confirmed"] is True
            assert ent_ok["subscriptions"][0]["confirmation_email_sent_at"] is not None

            # Verify email content (no PANs/secrets, correct recipient & details)
            assert len(sent_messages) == 1
            msg = sent_messages[0]
            assert msg["To"] == "buyer@example.com"
            assert "Payment Confirmed" in msg["Subject"]
            assert sub_id in str(msg)
            assert "inv_ok_1" in str(msg)

            # Replaying same webhook -> duplicate, NO second email sent!
            r_dup = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=ok_payload,
                headers={"stripe-signature": _sign_stripe(ok_payload, secret)},
            )
            assert r_dup.status_code == 200
            assert r_dup.json()["status"] == "duplicate"
            assert r_dup.json()["email_notified"] is False
            assert len(sent_messages) == 1

            # Verify ledger masks recipient email
            recent = get_notification_ledger().list_recent()
            assert len(recent) == 1
            assert "buyer@example.com" not in recent[0]["recipient_masked"]
            assert "***" in recent[0]["recipient_masked"]

            # Audit log recorded unlock & email dispatch
            actions = [a.action for a in ops_store.list_audit_logs()]
            assert "subscription_unlocked_payment_confirmed" in actions
            assert "payment_confirmation_email_sent" in actions
    finally:
        _teardown()


@pytest.mark.asyncio
async def test_billing_microservice_webhook_unlocks_and_email_unconfigured_is_safe(monkeypatch):
    _auth_store, ops_store, secret = _setup_env(monkeypatch)
    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.delenv("PAYMENT_EMAIL_WEBHOOK_URL", raising=False)
    get_settings.cache_clear()
    billing_app = create_billing_app(store=ops_store)

    from app.admin.models import SubscriptionCreateRequest, SubscriptionStatus

    sub = ops_store.create_subscription(
        SubscriptionCreateRequest(
            plan_tier="individual",
            status=SubscriptionStatus.PENDING_PAYMENT,
            country_code="US",
            monthly_amount_cents=2400,
            owner_user_id="usr-ms-1",
        ),
        contact_email="ms@example.com",
    )
    payload = json.dumps(
        {
            "id": "evt_ms_async_1",
            "type": "checkout.session.async_payment_succeeded",
            "data": {
                "object": {
                    "id": "cs_async_1",
                    "client_reference_id": sub.subscription_id,
                    "amount_total": sub.total_with_tax_minor,
                    "currency": sub.currency.lower(),
                }
            },
        }
    ).encode("utf-8")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=billing_app), base_url="http://billing.internal"
        ) as bc:
            res = await bc.post(
                "/api/v1/admin/webhooks/stripe",
                content=payload,
                headers={"stripe-signature": _sign_stripe(payload, secret)},
            )
            assert res.status_code == 200
            data = res.json()
            assert data["subscription_unlocked"] is True
            assert data["email_notified"] is False
            assert data["email_status"] == "email_transport_not_configured"
            updated = ops_store.get_subscription(sub.subscription_id)
            assert updated is not None and updated.payment_confirmed is True
            assert updated.status == SubscriptionStatus.ACTIVE
    finally:
        _teardown()


@pytest.mark.asyncio
async def test_email_webhook_and_html_crlf_sanitization(monkeypatch):
    _auth_store, ops_store, _secret = _setup_env(monkeypatch)
    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.setenv("PAYMENT_EMAIL_WEBHOOK_URL", "https://api.resend.com/emails")
    get_settings.cache_clear()
    settings = get_settings()
    settings.stripe_webhook_secret = SecretStr("whsec_x")

    from app.admin.models import SubscriptionCreateRequest, SubscriptionStatus

    sub = ops_store.create_subscription(
        SubscriptionCreateRequest(
            org_id="xss-org",
            org_name="<script>alert(1)</script>",
            plan_tier="business",
            status=SubscriptionStatus.PENDING_PAYMENT,
            country_code="US",
            monthly_amount_cents=16000,
            owner_user_id="usr-xss",
        ),
        contact_email="safe@example.com\r\nBcc: evil@attacker.com",
    )
    msg = build_payment_confirmed_email(
        to_email="safe@example.com\r\nBcc: evil@attacker.com",
        subscription=sub,
        amount_paid_minor=sub.total_with_tax_minor,
        invoice_id="<img src=x onerror=alert(1)>\r\nX-Evil: 1",
        event_id="evt_san",
        settings=settings,
    )
    assert "\r" not in msg["to"] and "\n" not in msg["to"]
    assert "<img" not in msg["html"]
    assert "&lt;img" in msg["html"]

    captured: List[Dict[str, Any]] = []

    class FakeResp:
        status_code = 200

    class FakeAsyncClient:
        def __init__(self, **_kw: Any) -> None:
            return None

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

        async def post(self, url: str, json: Dict[str, Any]) -> FakeResp:
            captured.append({"url": url, "json": json})
            return FakeResp()

    monkeypatch.setattr("app.admin.notifications.httpx.AsyncClient", FakeAsyncClient)
    from app.admin.notifications import send_payment_confirmed_email

    try:
        r = await send_payment_confirmed_email(
            to_email="safe@example.com",
            subscription=sub,
            amount_paid_minor=sub.total_with_tax_minor,
            invoice_id="inv_wh_1",
            event_id="evt_wh_1",
            settings=settings,
        )
        assert r["sent"] is True and r["channel"] == "webhook"
        assert captured and captured[0]["url"] == "https://api.resend.com/emails"

        # Unsafe webhook URL (SSRF / non-allowlisted host) rejected cleanly
        monkeypatch.setenv("PAYMENT_EMAIL_WEBHOOK_URL", "https://evil.attacker.invalid/hook")
        get_settings.cache_clear()
        bad_res = await send_payment_confirmed_email(
            to_email="safe@example.com",
            subscription=sub,
            amount_paid_minor=sub.total_with_tax_minor,
            invoice_id="inv_wh_bad",
            event_id="evt_wh_bad",
            settings=get_settings(),
        )
        assert bad_res["sent"] is False and bad_res["reason"] == "unsafe_webhook_url"

        # Invalid recipient email fails cleanly
        inv_mail = await send_payment_confirmed_email(
            to_email="not-an-email",
            subscription=sub,
            amount_paid_minor=sub.total_with_tax_minor,
            invoice_id="inv_bad_to",
            event_id="evt_bad_to",
            settings=get_settings(),
        )
        assert (
            inv_mail["sent"] is False and inv_mail["reason"] == "missing_or_invalid_recipient_email"
        )
    finally:
        _teardown()


@pytest.mark.asyncio
async def test_checkout_completed_paid_payment_intent_and_smtp_failure_resilience(monkeypatch):
    _auth_store, ops_store, _secret = _setup_env(monkeypatch)
    from app.admin.models import SubscriptionCreateRequest, SubscriptionStatus
    from app.admin.payment_confirmation import process_stripe_webhook_event

    # Simulate SMTP connection error -> subscription STILL unlocks immediately!
    class BrokenSMTP:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            raise OSError("smtp down")

    monkeypatch.setattr("app.admin.notifications.smtplib.SMTP", BrokenSMTP)
    try:
        sub1 = ops_store.create_subscription(
            SubscriptionCreateRequest(
                plan_tier="individual",
                status=SubscriptionStatus.PENDING_PAYMENT,
                country_code="US",
                monthly_amount_cents=2400,
                owner_user_id="usr-pi-1",
            )
        )
        r_pi = await process_stripe_webhook_event(
            {
                "id": "evt_pi_ok_1",
                "type": "payment_intent.succeeded",
                "data": {
                    "object": {
                        "id": "pi_1",
                        "metadata": {"subscription_id": sub1.subscription_id},
                        "amount_received": sub1.total_with_tax_minor,
                        "currency": "usd",
                        "receipt_email": "pi@example.com",
                        "customer_details": {"address": {"country": "US"}},
                    }
                },
            },
            store=ops_store,
            settings=get_settings(),
        )
        assert r_pi["subscription_unlocked"] is True
        assert r_pi["email_notified"] is False
        assert r_pi["email_status"] == "OSError"
        assert ops_store.find_subscription_for_gateway(sub1.subscription_id) is not None
        assert ops_store.find_subscription_for_gateway("does-not-exist") is None

        # checkout.session.completed with payment_status="paid" unlocks and extracts details email
        sub2 = ops_store.create_subscription(
            SubscriptionCreateRequest(
                plan_tier="individual",
                status=SubscriptionStatus.PENDING_PAYMENT,
                country_code="JP",
                monthly_amount_cents=3500,
                owner_user_id="usr-cs-2",
            )
        )
        r_cs = await process_stripe_webhook_event(
            {
                "id": "evt_cs_paid_2",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": "cs_paid_2",
                        "payment_status": "paid",
                        "client_reference_id": sub2.subscription_id,
                        "amount_total": sub2.total_with_tax_minor,
                        "currency": "jpy",
                        "customer_details": {
                            "email": "jp@example.com",
                            "address": {"country": "JP"},
                        },
                    }
                },
            },
            store=ops_store,
            settings=get_settings(),
        )
        assert r_cs["subscription_unlocked"] is True
        assert ops_store.get_subscription(sub2.subscription_id).payment_confirmed is True
        # payment_intent.payment_failed keeps an unpaid sub locked
        sub3 = ops_store.create_subscription(
            SubscriptionCreateRequest(
                plan_tier="individual",
                status=SubscriptionStatus.PENDING_PAYMENT,
                country_code="US",
                monthly_amount_cents=2400,
                owner_user_id="usr-pi-3",
            )
        )
        r_fail = await process_stripe_webhook_event(
            {
                "id": "evt_pi_fail_3",
                "type": "payment_intent.payment_failed",
                "data": {
                    "object": {
                        "id": "pi_fail_3",
                        "metadata": {"subscription_id": sub3.subscription_id},
                        "amount": sub3.total_with_tax_minor,
                        "currency": "usd",
                    }
                },
            },
            store=ops_store,
            settings=get_settings(),
        )
        assert r_fail["subscription_unlocked"] is False
        assert ops_store.get_subscription(sub3.subscription_id).payment_confirmed is False
    finally:
        _teardown()
