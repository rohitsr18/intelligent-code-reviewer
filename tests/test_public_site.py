"""Tests for Branch 59: Dynamic Public Website, macOS/Windows Plans & Live Admin Sync."""

import httpx
import pytest

from app.admin.alerts import get_alert_engine
from app.admin.catalog import build_public_quote, compute_unit_price_minor
from app.admin.monitor import get_performance_monitor
from app.core.config import get_settings
from app.main import app
from services.gateway.main import create_app as create_gateway_app


def test_server_authoritative_pricing_and_fx_math():
    assert compute_unit_price_minor("community_byok", "US") == 0
    assert compute_unit_price_minor("team_flat", "US") == 1900
    assert compute_unit_price_minor("team_flat", "IN") == 159600  # 19 * 84 * 100 paise
    assert compute_unit_price_minor("team_flat", "JP") == 2907  # 19 * 153 JPY (zero-decimal)

    # Enterprise enforces minimum 5 seats even if client asks for 1
    q_ent = build_public_quote(
        plan_tier="enterprise_vpc",
        country_code="IN",
        seats=1,
        billing_cycle="annual",
        platform="windows",
        seller_country_code="IN",
    )
    assert q_ent["seats"] == 5
    assert q_ent["currency"] == "INR"
    assert q_ent["annual_discount_pct"] == 15.0
    assert q_ent["discount_minor"] > 0
    assert q_ent["effective_tax_rate_bps"] == 1800
    assert q_ent["total_minor"] == q_ent["subtotal_minor"] + q_ent["tax_amount_minor"]

    # Cross-border B2B reverse charge (DE buyer, US seller)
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
    assert q_de["currency"] == "EUR"
    assert q_de["reverse_charge_applied"] is True
    assert q_de["tax_amount_minor"] == 0

    with pytest.raises(ValueError, match="Unsupported plan_tier"):
        compute_unit_price_minor("unknown_plan", "US")
    with pytest.raises(ValueError, match="billing_cycle"):
        build_public_quote(
            plan_tier="team_flat", country_code="US", seats=1, billing_cycle="weekly"
        )
    with pytest.raises(ValueError, match="platform"):
        build_public_quote(plan_tier="team_flat", country_code="US", seats=1, platform="linux_tv")


@pytest.mark.asyncio
async def test_public_website_security_and_live_sync_with_admin(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_performance_monitor().reset()
    get_alert_engine().reset()

    eng = {"x-mock-user-id": "web-e1", "x-mock-user-email": "e@company.local"}
    adm = {
        "x-mock-user-id": "web-a1",
        "x-mock-user-email": "a@company.local",
        "x-mock-user-role": "admin",
    }

    settings = get_settings()
    orig_pe = settings.payments_enabled
    orig_seller = settings.billing_seller_country
    try:
        settings.payments_enabled = False
        settings.billing_seller_country = "US"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as c:
            # Strict CSP React HTML/CSS/JS routes
            for path in ("/site", "/pricing"):
                r = await c.get(path)
                assert r.status_code == 200 and "website.js" in r.text
                assert 'id="root"' in r.text
                assert "script-src 'self'" in r.headers.get("content-security-policy", "")
            assert (await c.get("/static/website/assets/website.css")).status_code == 200
            assert (await c.get("/static/website/assets/website.js")).status_code == 200

            # Catalog localized for India with macOS & Windows options
            r_cat = await c.get("/api/v1/public/catalog?country=IN")
            assert r_cat.status_code == 200
            cat = r_cat.json()
            assert cat["active_country"]["currency"] == "INR"
            assert {p["id"] for p in cat["platforms"]} == {"macos", "windows", "both"}
            assert len(cat["plans"]) == 3

            # Reject missing terms consent, bad email, and raw PAN in org_name
            base_bad = {
                "org_id": "bad-web-co",
                "org_name": "Bad Co",
                "contact_email": "buyer@example.com",
                "plan_tier": "team_flat",
                "country_code": "IN",
                "seats": 2,
                "billing_cycle": "monthly",
                "platform": "windows",
                "accepted_terms": False,
            }
            assert (await c.post("/api/v1/public/subscribe", json=base_bad)).status_code == 422
            assert (
                await c.post(
                    "/api/v1/public/subscribe",
                    json=dict(base_bad, accepted_terms=True, contact_email="not-an-email"),
                )
            ).status_code == 422
            assert (
                await c.post(
                    "/api/v1/public/subscribe",
                    json=dict(base_bad, accepted_terms=True, org_name="4111 1111 1111 1111"),
                )
            ).status_code == 422

            # Authoritative server-side quote
            r_q = await c.post(
                "/api/v1/public/quote",
                json={
                    "plan_tier": "team_flat",
                    "country_code": "IN",
                    "seats": 3,
                    "billing_cycle": "annual",
                    "platform": "windows",
                },
            )
            assert r_q.status_code == 200
            assert r_q.headers["cache-control"] == "no-store"
            q = r_q.json()
            assert q["currency"] == "INR" and q["effective_tax_rate_bps"] == 1800

            # 1) Free BYOK signup on macOS -> active/succeeded immediately
            r_free = await c.post(
                "/api/v1/public/subscribe",
                json={
                    "org_id": "mac-byok-co",
                    "org_name": "Mac Indie Studio",
                    "contact_email": "founder@macindie.dev",
                    "plan_tier": "community_byok",
                    "country_code": "US",
                    "seats": 1,
                    "billing_cycle": "monthly",
                    "platform": "macos",
                    "accepted_terms": True,
                },
                headers={"Idempotency-Key": "idem-mac-free-0001"},
            )
            assert r_free.status_code == 201
            free_data = r_free.json()
            assert free_data["mode"] == "activated_free"
            assert free_data["subscription_status"] == "active"
            assert free_data["payment_status"] == "succeeded"
            assert "source .venv/bin/activate" in free_data["install_command"]

            # 2) Paid Windows annual signup in India -> ignores tampered client price, stays pending
            idem_win = "idem-win-in-0002"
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
                "total_minor": 1,  # Attempted price tampering — must be ignored!
            }
            r_win1 = await c.post(
                "/api/v1/public/subscribe",
                json=win_payload,
                headers={"Idempotency-Key": idem_win},
            )
            assert r_win1.status_code == 201
            win_data = r_win1.json()
            assert win_data["total_minor"] == q["total_minor"]
            assert win_data["subscription_status"] == "trialing"
            assert win_data["payment_status"] == "pending"
            assert "Activate.ps1" in win_data["install_command"]

            # Idempotent retry returns exact same record with duplicate=True
            r_win2 = await c.post(
                "/api/v1/public/subscribe",
                json=win_payload,
                headers={"Idempotency-Key": idem_win},
            )
            assert r_win2.status_code == 200
            assert r_win2.json()["duplicate"] is True
            assert r_win2.json()["subscription_id"] == win_data["subscription_id"]

            # Verify live sync inside strictly Role.ADMIN-protected /admin endpoints
            assert (await c.get("/api/v1/admin/subscriptions", headers=eng)).status_code == 403
            subs = (await c.get("/api/v1/admin/subscriptions", headers=adm)).json()
            pays = (await c.get("/api/v1/admin/payments", headers=adm)).json()
            audits = (await c.get("/api/v1/admin/audit-logs", headers=adm)).json()

            sub_ids = {s["subscription_id"]: s for s in subs}
            assert free_data["subscription_id"] in sub_ids
            assert sub_ids[free_data["subscription_id"]]["platform"] == "macos"
            assert win_data["subscription_id"] in sub_ids
            wsub = sub_ids[win_data["subscription_id"]]
            assert wsub["platform"] == "windows"
            assert wsub["country_code"] == "IN"
            assert wsub["currency"] == "INR"
            assert wsub["billing_cycle"] == "annual"

            pay_ids = {p["payment_id"]: p for p in pays}
            assert win_data["payment_id"] in pay_ids
            assert pay_ids[win_data["payment_id"]]["total_minor"] == q["total_minor"]

            # Audit log masks contact email (no raw PII leaked)
            web_audits = [a for a in audits if a["action"] == "website_subscription_requested"]
            assert len(web_audits) >= 2
            assert all("***" in a["actor_email"] for a in web_audits)
            assert all("billing@winindia.in" != a["actor_email"] for a in web_audits)

            # Gateway microservice serves /site and /pricing shells and routes catalog to public-site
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
        get_performance_monitor().reset()
        get_alert_engine().reset()
