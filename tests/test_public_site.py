"""Tests for Branch 59/64: Public Website, Customer Auth, Subscription Gate & OS Downloads."""

import hashlib
import io
import zipfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.admin.alerts import get_alert_engine
from app.admin.catalog import build_public_quote, compute_unit_price_minor
from app.admin.monitor import get_performance_monitor
from app.admin.store import get_admin_store
from app.admin.user_auth import USER_CSRF_HEADER, USER_SESSION_COOKIE, get_customer_auth_store
from app.core.config import get_settings
from app.main import app
from services.gateway.main import create_app as create_gateway_app


def test_server_authoritative_pricing_and_fx_math():
    assert compute_unit_price_minor("individual", "US") == 2400
    assert compute_unit_price_minor("individual", "IN") == 201600
    assert compute_unit_price_minor("individual", "JP") == 3672
    assert compute_unit_price_minor("business", "US") == 16000
    with pytest.raises(ValueError, match="Unsupported plan_tier"):
        compute_unit_price_minor("community_byok", "US")
    with pytest.raises(ValueError, match="Unsupported plan_tier"):
        compute_unit_price_minor("team_flat", "US")
    with pytest.raises(ValueError, match="Unsupported plan_tier"):
        compute_unit_price_minor("enterprise_vpc", "US")

    q_biz = build_public_quote(
        plan_tier="business",
        country_code="IN",
        seats=1,
        billing_cycle="annual",
        platform="windows",
        seller_country_code="IN",
    )
    assert (
        q_biz["seats"] == 1
        and q_biz["total_users"] == 10
        and q_biz["max_member_users"] == 9
        and q_biz["currency"] == "INR"
        and q_biz["effective_tax_rate_bps"] == 1800
    )

    q_de = build_public_quote(
        plan_tier="individual",
        country_code="DE",
        seats=2,
        billing_cycle="monthly",
        platform="macos",
        seller_country_code="US",
        customer_tax_id="DE123456789",
        is_b2b=True,
    )
    assert (
        q_de["seats"] == 1
        and q_de["max_member_users"] == 0
        and q_de["currency"] == "EUR"
        and q_de["reverse_charge_applied"] is True
        and q_de["tax_amount_minor"] == 0
    )

    with pytest.raises(ValueError, match="Unsupported plan_tier"):
        compute_unit_price_minor("unknown_plan", "US")
    with pytest.raises(ValueError, match="billing_cycle"):
        build_public_quote(
            plan_tier="individual", country_code="US", seats=1, billing_cycle="weekly"
        )
    with pytest.raises(ValueError, match="platform"):
        build_public_quote(plan_tier="individual", country_code="US", seats=1, platform="linux_tv")


def _new_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    )


@pytest.mark.asyncio
async def test_public_website_customer_auth_subscription_gate_and_downloads(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_performance_monitor().reset()
    get_alert_engine().reset()
    get_customer_auth_store().reset_all()

    eng = {"x-mock-user-id": "web-e1", "x-mock-user-email": "e@company.local"}
    adm = {
        "x-mock-user-id": "web-a1",
        "x-mock-user-email": "a@company.local",
        "x-mock-user-role": "admin",
    }

    settings = get_settings()
    orig_pe = settings.payments_enabled
    orig_seller = settings.billing_seller_country
    orig_enforce = settings.subscription_enforcement_enabled
    try:
        settings.payments_enabled = False
        settings.billing_seller_country = "US"
        settings.subscription_enforcement_enabled = False

        async with _new_client() as anon, _new_client() as user_a, _new_client() as user_b:
            for path in ("/site", "/pricing"):
                r = await anon.get(path)
                assert r.status_code == 200 and "website.js" in r.text and 'id="root"' in r.text
                assert "script-src 'self'" in r.headers.get("content-security-policy", "")
            assert (await anon.get("/static/website/assets/website.css")).status_code == 200
            assert (await anon.get("/static/website/assets/website.js")).status_code == 200

            # Catalog localized for India — zero free tier, 7-day trial + global card brands!
            r_cat = await anon.get("/api/v1/public/catalog?country=IN")
            assert r_cat.status_code == 200 and r_cat.json()["active_country"]["currency"] == "INR"
            assert r_cat.json()["free_tier_available"] is False
            assert r_cat.json()["trial_days"] == 7
            assert "visa" in {b["id"] for b in r_cat.json()["supported_card_brands"]}
            assert all(p["id"] != "community_byok" for p in r_cat.json()["plans"])
            assert {p["id"] for p in r_cat.json()["plans"]} == {"individual", "business"}

            # Unauthenticated subscribe & download MUST fail closed (401)
            win_payload = {
                "org_id": "win-in-co",
                "org_name": "Win India Labs",
                "contact_email": "billing@winindia.in",
                "plan_tier": "business",
                "country_code": "IN",
                "seats": 3,
                "billing_cycle": "annual",
                "platform": "windows",
                "card_brand": "mastercard",
                "card_last4": "4242",
                "accepted_terms": True,
                "accepted_trial_terms": True,
                "total_minor": 1,
            }
            assert (
                await anon.post("/api/v1/public/subscribe", json=win_payload)
            ).status_code == 401
            # Downloads are open for macOS and Windows even without signing in or subscribing
            r_anon_win = await anon.get("/api/v1/public/downloads/windows")
            assert r_anon_win.status_code == 200
            assert r_anon_win.headers["content-type"] == "application/zip"
            with zipfile.ZipFile(io.BytesIO(r_anon_win.content)) as zf:
                assert "verify_subscription.py" in zf.namelist()
            assert (await anon.get("/api/v1/public/downloads/macos")).status_code == 200

            # User A registers & signs in; customer token cannot access /api/v1/admin/*
            r_reg_a = await user_a.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Aarav Dev",
                    "email": "aarav@winindia.in",
                    "password": "Aarav!Password123",
                    "accepted_terms": True,
                },
            )
            assert r_reg_a.status_code == 201
            csrf_a = r_reg_a.json()["csrf_token"]
            assert user_a.cookies.get(USER_SESSION_COOKIE)
            assert (await user_a.get("/api/v1/admin/overview")).status_code == 403

            # CSRF required on cookie-authenticated subscribe
            assert (
                await user_a.post("/api/v1/public/subscribe", json=win_payload)
            ).status_code == 403

            # Reject missing terms consent, bad email, raw PAN
            assert (
                await user_a.post(
                    "/api/v1/public/subscribe",
                    json=dict(win_payload, accepted_terms=False),
                    headers={USER_CSRF_HEADER: csrf_a},
                )
            ).status_code == 422
            assert (
                await user_a.post(
                    "/api/v1/public/subscribe",
                    json=dict(win_payload, contact_email="bad"),
                    headers={USER_CSRF_HEADER: csrf_a},
                )
            ).status_code == 422
            assert (
                await user_a.post(
                    "/api/v1/public/subscribe",
                    json=dict(win_payload, org_name="4111 1111 1111 1111"),
                    headers={USER_CSRF_HEADER: csrf_a},
                )
            ).status_code == 422

            # Authoritative server-side quote
            q = (
                await anon.post(
                    "/api/v1/public/quote",
                    json={
                        "plan_tier": "business",
                        "country_code": "IN",
                        "seats": 3,
                        "billing_cycle": "annual",
                        "platform": "windows",
                    },
                )
            ).json()

            # Checkout starts PENDING_PAYMENT — NEVER unlocked before payment gateway confirmation!
            r_win1 = await user_a.post(
                "/api/v1/public/subscribe",
                json=win_payload,
                headers={USER_CSRF_HEADER: csrf_a, "Idempotency-Key": "idem-win-in-0002"},
            )
            assert r_win1.status_code == 201
            win_data = r_win1.json()
            assert win_data["total_minor"] == q["total_minor"]
            assert win_data["trial_days"] == 7
            assert win_data["due_today_minor"] == 0
            assert win_data["card_brand"] == "mastercard"
            assert win_data["card_last4"] == "4242"
            assert win_data["subscription_status"] == "pending_payment"
            assert win_data["payment_confirmed"] is False
            assert win_data["download_ready"] is False
            assert win_data["allowed_downloads"] == []

            # Downloads remain available before confirmation (without leaking sub ID);
            # full CodeClap entitlement & review service stay locked until gateway confirms.
            r_pre_win = await user_a.get("/api/v1/public/downloads/windows")
            assert r_pre_win.status_code == 200
            assert win_data["subscription_id"].encode("utf-8") not in r_pre_win.content
            assert (await user_a.get("/api/v1/public/downloads/macos")).status_code == 200
            assert (await user_a.get("/api/v1/public/account/entitlement")).json()[
                "has_active_subscription"
            ] is False

            # Idempotent retry returns duplicate=True
            r_win2 = await user_a.post(
                "/api/v1/public/subscribe",
                json=win_payload,
                headers={USER_CSRF_HEADER: csrf_a, "Idempotency-Key": "idem-win-in-0002"},
            )
            assert r_win2.status_code == 200 and r_win2.json()["duplicate"] is True

            # User B cannot download, see, or cancel User A's subscription (zero BOLA/IDOR)
            r_reg_b = await user_b.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Other User",
                    "email": "other@example.com",
                    "password": "Other!Password123",
                    "accepted_terms": True,
                },
            )
            csrf_b = r_reg_b.json()["csrf_token"]
            assert (await user_b.get("/api/v1/public/account/entitlement")).json()[
                "subscriptions"
            ] == []
            assert (await user_b.get("/api/v1/public/account/entitlement")).json()[
                "has_active_subscription"
            ] is False
            assert (await user_b.get("/api/v1/public/downloads/windows")).status_code == 200
            assert (
                await user_b.post(
                    f"/api/v1/public/subscriptions/{win_data['subscription_id']}/cancel",
                    headers={USER_CSRF_HEADER: csrf_b},
                )
            ).status_code == 404

            # Admin manual activation MUST be blocked (409) before gateway confirms payment
            assert (await anon.get("/api/v1/admin/subscriptions", headers=eng)).status_code == 403
            r_manual_block = await anon.put(
                f"/api/v1/admin/subscriptions/{win_data['subscription_id']}/status",
                json={"status": "active"},
                headers=adm,
            )
            assert r_manual_block.status_code == 409

            # Verified payment gateway confirmation IMMEDIATELY unlocks BOTH Windows and macOS ZIPs
            sub_conf, outcome = get_admin_store().confirm_subscription_payment(
                win_data["subscription_id"],
                amount_paid_minor=win_data["total_minor"],
                currency=win_data["currency"],
                provider="stripe",
                event_id="evt_win_confirm_1",
                invoice_id="inv_win_1",
            )
            assert outcome == "confirmed" and sub_conf is not None and sub_conf.payment_confirmed

            r_dl_win = await user_a.get("/api/v1/public/downloads/windows")
            assert r_dl_win.status_code == 200
            assert r_dl_win.headers["content-type"] == "application/zip"
            sha_hdr = r_dl_win.headers["x-content-sha256"]
            assert hashlib.sha256(r_dl_win.content).hexdigest() == sha_hdr
            with zipfile.ZipFile(io.BytesIO(r_dl_win.content)) as zf:
                assert "run-codeclap.ps1" in zf.namelist()
            r_dl_mac_same = await user_a.get("/api/v1/public/downloads/macos")
            assert r_dl_mac_same.status_code == 200
            with zipfile.ZipFile(io.BytesIO(r_dl_mac_same.content)) as zf:
                assert "run-codeclap.sh" in zf.namelist()

            # Free tier (community_byok) is rejected (422)
            assert (
                await user_a.post(
                    "/api/v1/public/subscribe",
                    json=dict(win_payload, org_id="free-try", plan_tier="community_byok"),
                    headers={USER_CSRF_HEADER: csrf_a},
                )
            ).status_code == 422

            # Repeat subscription by User A is NOT trial-eligible -> due_today > 0, pending_payment
            r_repeat = await user_a.post(
                "/api/v1/public/subscribe",
                json={
                    "org_id": "repeat-team-co",
                    "org_name": "Repeat Team",
                    "contact_email": "aarav@winindia.in",
                    "plan_tier": "business",
                    "country_code": "US",
                    "seats": 5,
                    "billing_cycle": "monthly",
                    "platform": "both",
                    "card_brand": "amex",
                    "accepted_terms": True,
                    "accepted_trial_terms": True,
                },
                headers={USER_CSRF_HEADER: csrf_a, "Idempotency-Key": "idem-repeat-0001"},
            )
            assert r_repeat.status_code == 201
            assert r_repeat.json()["trial_days"] == 0
            assert r_repeat.json()["trial_eligible"] is False
            assert r_repeat.json()["due_today_minor"] > 0
            assert r_repeat.json()["subscription_status"] == "pending_payment"
            assert r_repeat.json()["download_ready"] is False

            # User A cancels their confirmed active subscription -> non-refundable, keeps period access
            r_cancel = await user_a.post(
                f"/api/v1/public/subscriptions/{win_data['subscription_id']}/cancel",
                headers={USER_CSRF_HEADER: csrf_a},
            )
            assert r_cancel.status_code == 200
            assert r_cancel.json()["status"] == "active"
            assert r_cancel.json()["auto_renew"] is False
            assert r_cancel.json()["cancel_at_period_end"] is True
            assert (await user_a.get("/api/v1/public/downloads/macos")).status_code == 200

            # Admin cannot manually unlock the unconfirmed repeat subscription (409)
            r_act_block = await anon.put(
                f"/api/v1/admin/subscriptions/{r_repeat.json()['subscription_id']}/status",
                json={"status": "active"},
                headers=adm,
            )
            assert r_act_block.status_code == 409
            # Once repeat subscription payment is confirmed by gateway, access stays unlocked
            _sub2, outcome2 = get_admin_store().confirm_subscription_payment(
                r_repeat.json()["subscription_id"],
                amount_paid_minor=r_repeat.json()["total_minor"],
                currency=r_repeat.json()["currency"],
                provider="stripe",
                event_id="evt_repeat_confirm_1",
                invoice_id="inv_repeat_1",
            )
            assert outcome2 == "confirmed"
            assert (await user_a.get("/api/v1/public/downloads/macos")).status_code == 200

            # Strict fail-closed subscription gate rejects unauthenticated callers (401)
            # even if mock headers are passed, and rejects signed-in unsubscribed users (402).
            settings.subscription_enforcement_enabled = True
            r_unauth_rev = await anon.post(
                "/api/v1/review/submit",
                json={"code": "def f(): return 1\n", "language": "python"},
                headers={"x-mock-user-id": "unsub-user", "x-mock-user-email": "u@none.dev"},
            )
            assert r_unauth_rev.status_code == 401
            r_blocked_rev = await user_b.post(
                "/api/v1/review/submit",
                json={"code": "def f(): return 1\n", "language": "python"},
                headers={USER_CSRF_HEADER: csrf_b},
            )
            assert r_blocked_rev.status_code == 402

            # Audit log masks contact email
            audits = (await anon.get("/api/v1/admin/audit-logs", headers=adm)).json()
            web_audits = [a for a in audits if a["action"] == "website_subscription_requested"]
            assert len(web_audits) >= 2 and all("***" in a["actor_email"] for a in web_audits)

            # Gateway microservice serves /site and /pricing shells
            gw_app = create_gateway_app()
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gw_app), base_url="http://localhost:8080"
            ) as gwc:
                assert (await gwc.get("/site")).status_code == 200
                assert (await gwc.get("/pricing")).status_code == 200
                assert (await gwc.get("/api/v1/public/catalog?country=GB")).status_code == 503
    finally:
        settings.payments_enabled = orig_pe
        settings.billing_seller_country = orig_seller
        settings.subscription_enforcement_enabled = orig_enforce
        get_performance_monitor().reset()
        get_alert_engine().reset()
        get_customer_auth_store().reset_all()


@pytest.mark.asyncio
async def test_trial_card_validation_expired_trial_and_session_lifecycle(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_performance_monitor().reset()
    get_alert_engine().reset()
    get_customer_auth_store().reset_all()
    store = get_admin_store()
    assert store.has_used_trial(None) is False

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    ) as client:
        # Mismatched confirm_password rejected (422)
        assert (
            await client.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Mismatch User",
                    "email": "mismatch@example.com",
                    "password": "Edge!Password123",
                    "confirm_password": "Edge!Password999",
                    "accepted_terms": True,
                },
            )
        ).status_code == 422

        # Register, inspect /auth/me, sign out, and confirm unauthenticated /auth/me fails closed
        r_reg = await client.post(
            "/api/v1/public/auth/register",
            json={
                "display_name": "Trial Validator",
                "email": "trial-edge@example.com",
                "password": "Edge!Password123",
                "confirm_password": "Edge!Password123",
                "accepted_terms": True,
            },
        )
        assert r_reg.status_code == 201
        csrf = r_reg.json()["csrf_token"]

        r_me = await client.get("/api/v1/public/auth/me")
        assert r_me.status_code == 200
        assert r_me.json()["entitlement"]["trial_eligible"] is True
        assert r_me.json()["entitlement"]["trial_days"] == 7

        # Invalid card brand, last4, and missing trial consent are rejected (422)
        base_sub = {
            "org_id": "edge-trial-org",
            "org_name": "Edge Trial Org",
            "contact_email": "trial-edge@example.com",
            "plan_tier": "business",
            "country_code": "US",
            "seats": 2,
            "billing_cycle": "monthly",
            "platform": "both",
            "card_brand": "visa",
            "accepted_terms": True,
            "accepted_trial_terms": True,
        }
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, card_brand="discover"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, card_brand="unionpay"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        # UPI & RuPay are blocked for US (non-UPI) billing country (422)
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, country_code="US", card_brand="upi"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, country_code="US", card_brand="rupay"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        # Catalog exposes RuPay & UPI for India, SG, AE, FR — and omits them for US
        for cc in ("IN", "SG", "AE", "FR"):
            r_cc = await client.get(f"/api/v1/public/catalog?country={cc}")
            ids = {b["id"] for b in r_cc.json()["supported_card_brands"]}
            assert r_cc.json()["upi_enabled"] is True
            assert {"rupay", "upi"}.issubset(ids)
        r_us = await client.get("/api/v1/public/catalog?country=US")
        assert r_us.json()["upi_enabled"] is False
        assert {"rupay", "upi"}.isdisjoint({b["id"] for b in r_us.json()["supported_card_brands"]})
        # UPI rejects card_last4 even for India
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, country_code="IN", card_brand="upi", card_last4="4242"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, card_brand="unknown_net"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, card_last4="12AB"),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/public/subscribe",
                json=dict(base_sub, accepted_trial_terms=False),
                headers={USER_CSRF_HEADER: csrf},
            )
        ).status_code == 422

        # Quote reflects trial eligibility and accepts global card brand
        r_q = await client.post(
            "/api/v1/public/quote",
            json={
                "plan_tier": "business",
                "country_code": "US",
                "seats": 2,
                "billing_cycle": "monthly",
                "card_brand": "jcb",
            },
        )
        assert r_q.status_code == 200
        assert r_q.json()["due_today_minor"] == 0
        assert r_q.json()["trial_eligible"] is True

        # Start trial, then simulate trial expiration -> downloads denied (402)
        r_sub = await client.post(
            "/api/v1/public/subscribe",
            json=base_sub,
            headers={USER_CSRF_HEADER: csrf},
        )
        assert r_sub.status_code == 201
        sub_id = r_sub.json()["subscription_id"]
        owner_id = r_me.json()["user"]["user_id"]
        assert store.has_used_trial(owner_id) is True

        with store._lock:
            store._subscriptions[sub_id] = store._subscriptions[sub_id].model_copy(
                update={"trial_ends_at": datetime.now(timezone.utc) - timedelta(minutes=5)}
            )
        # Downloads stay open even after trial expires, while entitlement is inactive
        assert (await client.get("/api/v1/public/downloads/windows")).status_code == 200
        assert (await client.get("/api/v1/public/account/entitlement")).json()[
            "has_active_subscription"
        ] is False

        # Canceling a payment-confirmed ACTIVE subscription stops auto-renew at period end
        confirmed_sub, outcome = store.confirm_subscription_payment(
            sub_id,
            amount_paid_minor=r_sub.json()["total_minor"],
            currency=r_sub.json()["currency"],
            provider="stripe",
            event_id="evt_edge_confirm_1",
        )
        assert outcome == "confirmed" and confirmed_sub is not None
        r_cancel_active = await client.post(
            f"/api/v1/public/subscriptions/{sub_id}/cancel",
            headers={USER_CSRF_HEADER: csrf},
        )
        assert r_cancel_active.status_code == 200
        assert r_cancel_active.json()["status"] == "active"
        assert r_cancel_active.json()["auto_renew"] is False
        assert r_cancel_active.json()["cancel_at_period_end"] is True
        assert (await client.get("/api/v1/public/downloads/linux")).status_code == 400

        # Logout clears session cookie
        r_out = await client.post(
            "/api/v1/public/auth/logout",
            headers={USER_CSRF_HEADER: csrf},
        )
        assert r_out.status_code == 200
        assert (await client.get("/api/v1/public/auth/me")).status_code == 401

    get_performance_monitor().reset()
    get_alert_engine().reset()
    get_customer_auth_store().reset_all()
