"""Integration tests for the separated apps/website & apps/admin and 13-microservice mesh."""

import hashlib
import hmac
import json
import time

import httpx
import pytest
from pydantic import SecretStr

from app.admin.alerts import AlertEngine
from app.admin.monitor import PerformanceMonitor
from app.admin.store import AdminOperationsStore
from app.core.config import get_settings
from app.microservices import (
    ALL_SERVICE_NAMES,
    MicroservicesSettings,
    ServiceClient,
    ServiceRegistry,
)
from services.admin_portal.main import create_app as create_admin_app
from services.billing_tax.main import create_app as create_billing_app
from services.gateway.main import create_app as create_gateway_app
from services.monitoring_alerts.main import create_app as create_monitoring_app
from services.public_site.main import create_app as create_public_site_app


def _wire_client(
    reg: ServiceRegistry, name: str, app_obj, ms_settings: MicroservicesSettings
) -> None:
    reg.register(
        ServiceClient(
            name,
            f"http://{name}.internal",
            transport=httpx.ASGITransport(app=app_obj),
            settings=ms_settings,
            max_retries_get=0,
        )
    )


@pytest.mark.asyncio
async def test_13_service_mesh_isolation_auth_and_live_sync(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "mesh-secret-token-for-tests-12345")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    ms_cfg = get_microservices_settings()
    settings = get_settings()
    orig_pe = settings.payments_enabled
    orig_sec = settings.stripe_webhook_secret
    orig_seller = settings.billing_seller_country

    try:
        assert len(ALL_SERVICE_NAMES) == 13
        assert {"billing-tax", "monitoring-alerts", "public-site", "admin-portal"}.issubset(
            set(ALL_SERVICE_NAMES)
        )
        settings.billing_seller_country = "IN"
        settings.payments_enabled = True
        settings.stripe_webhook_secret = SecretStr("whsec_mesh_secret_123")

        billing_store = AdminOperationsStore()
        mon = PerformanceMonitor(max_samples=100)
        alerts = AlertEngine()

        # Standalone microservices with isolated registries
        billing_app = create_billing_app(store=billing_store)

        mon_reg = ServiceRegistry(settings=ms_cfg)
        _wire_client(mon_reg, "billing-tax", billing_app, ms_cfg)
        mon_app = create_monitoring_app(monitor=mon, alerts=alerts, registry=mon_reg)

        site_reg = ServiceRegistry(settings=ms_cfg)
        _wire_client(site_reg, "billing-tax", billing_app, ms_cfg)
        _wire_client(site_reg, "monitoring-alerts", mon_app, ms_cfg)
        site_app = create_public_site_app(registry=site_reg)

        admin_reg = ServiceRegistry(settings=ms_cfg)
        _wire_client(admin_reg, "billing-tax", billing_app, ms_cfg)
        _wire_client(admin_reg, "monitoring-alerts", mon_app, ms_cfg)
        admin_app = create_admin_app(registry=admin_reg)

        gw_reg = ServiceRegistry(settings=ms_cfg)
        _wire_client(gw_reg, "billing-tax", billing_app, ms_cfg)
        _wire_client(gw_reg, "monitoring-alerts", mon_app, ms_cfg)
        _wire_client(gw_reg, "public-site", site_app, ms_cfg)
        _wire_client(gw_reg, "admin-portal", admin_app, ms_cfg)
        gw_app = create_gateway_app(registry=gw_reg)

        # 1. Internal endpoints fail closed without shared secret
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=billing_app), base_url="http://billing-tax.internal"
        ) as bc:
            assert (await bc.get("/internal/v1/billing-summary")).status_code == 401
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=mon_app), base_url="http://monitoring-alerts.internal"
        ) as mc:
            assert (await mc.get("/internal/v1/alerts")).status_code == 401

        # 2. Full flow through API Gateway across all 4 new microservices
        eng = {"x-mock-user-id": "mesh-e", "x-mock-user-email": "e@local.dev"}
        adm = {
            "x-mock-user-id": "mesh-a",
            "x-mock-user-email": "a@local.dev",
            "x-mock-user-role": "admin",
        }
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gw_app), base_url="http://localhost:8080"
        ) as gw:
            # Separate React bundles served cleanly
            assert "website.js" in (await gw.get("/site")).text
            assert "admin.js" in (await gw.get("/admin")).text
            assert (await gw.get("/static/website/assets/website.js")).status_code == 200
            assert (await gw.get("/static/admin-console/assets/admin.js")).status_code == 200

            # Public website catalog & quote flow via gateway -> public-site -> billing-tax
            r_cat = await gw.get("/api/v1/public/catalog?country=IN")
            assert r_cat.status_code == 200 and r_cat.json()["active_country"]["currency"] == "INR"
            r_q = await gw.post(
                "/api/v1/public/quote",
                json={
                    "plan_tier": "business",
                    "country_code": "IN",
                    "seats": 2,
                    "billing_cycle": "monthly",
                    "platform": "windows",
                },
            )
            assert r_q.status_code == 200 and r_q.json()["effective_tax_rate_bps"] == 1800

            # Sign up customer first before subscribing (strict sign-in gate)
            r_reg = await gw.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Mesh Buyer",
                    "email": "ops@meshwin.in",
                    "password": "MeshBuyer!Pass123",
                    "accepted_terms": True,
                },
            )
            assert r_reg.status_code == 201
            u_csrf = r_reg.json()["csrf_token"]

            # Subscribe via gateway -> public-site -> billing-tax (+ monitoring-alerts)
            r_sub = await gw.post(
                "/api/v1/public/subscribe",
                json={
                    "org_id": "mesh-win-in",
                    "org_name": "Mesh Win India",
                    "contact_email": "ops@meshwin.in",
                    "plan_tier": "business",
                    "country_code": "IN",
                    "seats": 2,
                    "billing_cycle": "monthly",
                    "platform": "windows",
                    "accepted_terms": True,
                },
                headers={"Idempotency-Key": "mesh-idem-win-001", "X-User-CSRF": u_csrf},
            )
            assert r_sub.status_code == 201
            sub_id = r_sub.json()["subscription_id"]

            # RBAC enforced through gateway -> admin-portal
            assert (await gw.get("/api/v1/admin/overview", headers=eng)).status_code == 403
            r_ov = await gw.get("/api/v1/admin/overview", headers=adm)
            assert r_ov.status_code == 200
            assert r_ov.json()["config"]["seller_country"] == "IN"

            subs = (await gw.get("/api/v1/admin/subscriptions", headers=adm)).json()
            assert any(s["subscription_id"] == sub_id and s["platform"] == "windows" for s in subs)

            # Stripe webhook routed directly from gateway -> billing-tax without IAP
            payload = json.dumps(
                {
                    "id": "evt_mesh_fail_1",
                    "type": "invoice.payment_failed",
                    "data": {
                        "object": {
                            "id": "inv_m1",
                            "customer": "cus_mesh_1",
                            "amount_due": 11800,
                            "tax": 1800,
                            "currency": "inr",
                            "customer_address": {"country": "IN"},
                        }
                    },
                }
            ).encode("utf-8")
            ts = int(time.time())
            sig = hmac.new(
                b"whsec_mesh_secret_123",
                f"{ts}.".encode("ascii") + payload,
                hashlib.sha256,
            ).hexdigest()
            r_wh = await gw.post(
                "/api/v1/admin/webhooks/stripe",
                content=payload,
                headers={
                    "stripe-signature": f"t={ts},v1={sig}",
                    "Content-Type": "application/json",
                },
            )
            assert r_wh.status_code == 200 and r_wh.json()["status"] == "processed"

            # Admin triggers alert evaluation & acknowledges/resolves via monitoring-alerts
            r_ov2 = await gw.get("/api/v1/admin/overview", headers=adm)
            fail_alert = next(
                a
                for a in r_ov2.json()["active_alerts"]
                if a["alert_key"] == "billing:failed_payments"
            )
            aid = fail_alert["alert_id"]
            assert (
                await gw.post(f"/api/v1/admin/alerts/{aid}/acknowledge", headers=adm)
            ).status_code == 200
            assert (
                await gw.post(f"/api/v1/admin/alerts/{aid}/resolve", headers=adm)
            ).status_code == 200

            # Admin CRUD mutations work cleanly across microservices
            assert (await gw.get("/api/v1/admin/tax-profiles", headers=adm)).status_code == 200
            assert (
                await gw.post(
                    "/api/v1/admin/tax-quote",
                    json={"country_code": "JP", "subtotal_minor": 1005},
                    headers=adm,
                )
            ).status_code == 200
            # Manual admin unlock before gateway payment confirmation MUST return 409
            assert (
                await gw.put(
                    f"/api/v1/admin/subscriptions/{sub_id}/status",
                    json={"status": "active"},
                    headers=adm,
                )
            ).status_code == 409
            # Confirmed payment webhook through gateway -> billing-tax unlocks immediately
            sub_meta = next(s for s in subs if s["subscription_id"] == sub_id)
            ok_payload = json.dumps(
                {
                    "id": "evt_mesh_paid_1",
                    "type": "invoice.payment_succeeded",
                    "data": {
                        "object": {
                            "id": "inv_m_paid_1",
                            "metadata": {"subscription_id": sub_id},
                            "amount_paid": sub_meta["total_with_tax_minor"],
                            "currency": sub_meta["currency"].lower(),
                        }
                    },
                }
            ).encode("utf-8")
            ok_sig = hmac.new(
                b"whsec_mesh_secret_123",
                f"{ts}.".encode("ascii") + ok_payload,
                hashlib.sha256,
            ).hexdigest()
            r_wh_ok = await gw.post(
                "/api/v1/admin/webhooks/stripe",
                content=ok_payload,
                headers={
                    "stripe-signature": f"t={ts},v1={ok_sig}",
                    "Content-Type": "application/json",
                },
            )
            assert r_wh_ok.status_code == 200 and r_wh_ok.json()["subscription_unlocked"] is True
            assert (
                await gw.put(
                    f"/api/v1/admin/subscriptions/{sub_id}/status",
                    json={"status": "active"},
                    headers=adm,
                )
            ).status_code == 200
            assert (await gw.get("/api/v1/admin/payments", headers=adm)).status_code == 200
            assert (await gw.get("/api/v1/admin/audit-logs", headers=adm)).status_code == 200

        # 3. Fault isolation: if monitoring-alerts fails (503), checkout STILL succeeds!
        async def _down_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(503, json={"detail": "monitoring down"})

        iso_site_reg = ServiceRegistry(settings=ms_cfg)
        _wire_client(iso_site_reg, "billing-tax", billing_app, ms_cfg)
        iso_site_reg.register(
            ServiceClient(
                "monitoring-alerts",
                "http://monitoring-alerts.internal",
                transport=httpx.MockTransport(_down_handler),
                settings=ms_cfg,
                max_retries_get=0,
            )
        )
        iso_site = create_public_site_app(registry=iso_site_reg)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=iso_site), base_url="http://public-site.internal"
        ) as sc:
            r_iso_reg = await sc.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Iso Mac",
                    "email": "iso@mac.dev",
                    "password": "IsoMac!Password123",
                    "accepted_terms": True,
                },
            )
            assert r_iso_reg.status_code == 201
            r_iso = await sc.post(
                "/api/v1/public/subscribe",
                json={
                    "org_id": "iso-mac",
                    "org_name": "Iso Mac Co",
                    "contact_email": "iso@mac.dev",
                    "plan_tier": "individual",
                    "country_code": "US",
                    "seats": 1,
                    "billing_cycle": "monthly",
                    "platform": "both",
                    "card_brand": "visa",
                    "accepted_terms": True,
                    "accepted_trial_terms": True,
                },
                headers={"X-User-CSRF": r_iso_reg.json()["csrf_token"]},
            )
            assert (
                r_iso.status_code == 201
                and r_iso.json()["subscription_status"] == "pending_payment"
            )
            assert r_iso.json()["payment_confirmed"] is False
            assert r_iso.json()["trial_days"] == 7 and r_iso.json()["download_ready"] is False

        await gw_reg.aclose_all()
        await admin_reg.aclose_all()
        await site_reg.aclose_all()
        await mon_reg.aclose_all()
        await iso_site_reg.aclose_all()
    finally:
        settings.payments_enabled = orig_pe
        settings.stripe_webhook_secret = orig_sec
        settings.billing_seller_country = orig_seller
        get_microservices_settings.cache_clear()
