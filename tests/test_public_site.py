"""Tests for Branch 59/64: Public Website, Customer Auth, Subscription Gate & OS Downloads."""

import hashlib
import io
import zipfile

import httpx
import pytest

from app.admin.alerts import get_alert_engine
from app.admin.catalog import build_public_quote, compute_unit_price_minor
from app.admin.monitor import get_performance_monitor
from app.admin.user_auth import USER_CSRF_HEADER, USER_SESSION_COOKIE, get_customer_auth_store
from app.core.config import get_settings
from app.main import app
from services.gateway.main import create_app as create_gateway_app


def test_server_authoritative_pricing_and_fx_math():
    assert compute_unit_price_minor("community_byok", "US") == 0
    assert compute_unit_price_minor("team_flat", "US") == 1900
    assert compute_unit_price_minor("team_flat", "IN") == 159600
    assert compute_unit_price_minor("team_flat", "JP") == 2907

    q_ent = build_public_quote(
        plan_tier="enterprise_vpc",
        country_code="IN",
        seats=1,
        billing_cycle="annual",
        platform="windows",
        seller_country_code="IN",
    )
    assert (
        q_ent["seats"] == 5
        and q_ent["currency"] == "INR"
        and q_ent["effective_tax_rate_bps"] == 1800
    )

    q_de = build_public_quote(
        plan_tier="team_flat",
        country_code="DE",
        seats=2,
        billing_cycle="monthly",
        platform="macos",
        seller_country_code="US",
        customer_tax_id="DE123456789",
        is_b2b=True,
    )
    assert (
        q_de["currency"] == "EUR"
        and q_de["reverse_charge_applied"] is True
        and q_de["tax_amount_minor"] == 0
    )

    with pytest.raises(ValueError, match="Unsupported plan_tier"):
        compute_unit_price_minor("unknown_plan", "US")
    with pytest.raises(ValueError, match="billing_cycle"):
        build_public_quote(
            plan_tier="team_flat", country_code="US", seats=1, billing_cycle="weekly"
        )
    with pytest.raises(ValueError, match="platform"):
        build_public_quote(plan_tier="team_flat", country_code="US", seats=1, platform="linux_tv")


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

            # Catalog localized for India
            r_cat = await anon.get("/api/v1/public/catalog?country=IN")
            assert r_cat.status_code == 200 and r_cat.json()["active_country"]["currency"] == "INR"

            # Unauthenticated subscribe & download MUST fail closed (401)
            win_payload = {
                "org_id": "win-in-co",
                "org_name": "Win India Labs",
                "contact_email": "billing@winindia.in",
                "plan_tier": "team_flat",
                "country_code": "IN",
                "seats": 3,
                "billing_cycle": "annual",
                "platform": "windows",
                "accepted_terms": True,
                "total_minor": 1,
            }
            assert (
                await anon.post("/api/v1/public/subscribe", json=win_payload)
            ).status_code == 401
            assert (await anon.get("/api/v1/public/downloads/windows")).status_code == 401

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
                        "plan_tier": "team_flat",
                        "country_code": "IN",
                        "seats": 3,
                        "billing_cycle": "annual",
                        "platform": "windows",
                    },
                )
            ).json()

            # Paid Windows subscription stays trialing/pending -> download blocked (402)!
            r_win1 = await user_a.post(
                "/api/v1/public/subscribe",
                json=win_payload,
                headers={USER_CSRF_HEADER: csrf_a, "Idempotency-Key": "idem-win-in-0002"},
            )
            assert r_win1.status_code == 201
            win_data = r_win1.json()
            assert win_data["total_minor"] == q["total_minor"]
            assert win_data["download_ready"] is False
            assert (await user_a.get("/api/v1/public/downloads/windows")).status_code == 402

            # Idempotent retry returns duplicate=True
            r_win2 = await user_a.post(
                "/api/v1/public/subscribe",
                json=win_payload,
                headers={USER_CSRF_HEADER: csrf_a, "Idempotency-Key": "idem-win-in-0002"},
            )
            assert r_win2.status_code == 200 and r_win2.json()["duplicate"] is True

            # User B cannot download or see User A's subscription (zero BOLA/IDOR)
            await user_b.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Other User",
                    "email": "other@example.com",
                    "password": "Other!Password123",
                    "accepted_terms": True,
                },
            )
            assert (await user_b.get("/api/v1/public/account/entitlement")).json()[
                "subscriptions"
            ] == []
            assert (await user_b.get("/api/v1/public/downloads/windows")).status_code == 402

            # Admin activates User A's Windows subscription -> Windows ZIP unlocked, macOS 403!
            assert (await anon.get("/api/v1/admin/subscriptions", headers=eng)).status_code == 403
            r_act = await anon.put(
                f"/api/v1/admin/subscriptions/{win_data['subscription_id']}/status",
                json={"status": "active"},
                headers=adm,
            )
            assert r_act.status_code == 200

            r_dl_win = await user_a.get("/api/v1/public/downloads/windows")
            assert r_dl_win.status_code == 200
            assert r_dl_win.headers["content-type"] == "application/zip"
            sha_hdr = r_dl_win.headers["x-content-sha256"]
            assert hashlib.sha256(r_dl_win.content).hexdigest() == sha_hdr
            with zipfile.ZipFile(io.BytesIO(r_dl_win.content)) as zf:
                assert "run-code-sarathi.ps1" in zf.namelist()
            # Single active subscription entitles customer to BOTH Windows and macOS downloads!
            r_dl_mac_same = await user_a.get("/api/v1/public/downloads/macos")
            assert r_dl_mac_same.status_code == 200
            with zipfile.ZipFile(io.BytesIO(r_dl_mac_same.content)) as zf:
                assert "run-code-sarathi.sh" in zf.namelist()

            # Free BYOK macOS plan activates immediately -> macOS ZIP unlocked!
            r_free = await user_a.post(
                "/api/v1/public/subscribe",
                json={
                    "org_id": "mac-byok-co",
                    "org_name": "Mac Indie Studio",
                    "contact_email": "aarav@winindia.in",
                    "plan_tier": "community_byok",
                    "country_code": "US",
                    "seats": 1,
                    "billing_cycle": "monthly",
                    "platform": "macos",
                    "accepted_terms": True,
                },
                headers={USER_CSRF_HEADER: csrf_a, "Idempotency-Key": "idem-mac-free-0001"},
            )
            assert r_free.status_code == 201 and r_free.json()["download_ready"] is True
            r_dl_mac = await user_a.get("/api/v1/public/downloads/macos")
            assert r_dl_mac.status_code == 200
            with zipfile.ZipFile(io.BytesIO(r_dl_mac.content)) as zf:
                assert "run-code-sarathi.sh" in zf.namelist()

            # Optional code-reviewer subscription gate returns 402 when enabled
            settings.subscription_enforcement_enabled = True
            r_blocked_rev = await anon.post(
                "/api/v1/review/submit",
                json={"code": "def f(): return 1\n", "language": "python"},
                headers={"x-mock-user-id": "unsub-user", "x-mock-user-email": "u@none.dev"},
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
