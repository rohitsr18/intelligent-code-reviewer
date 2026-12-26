"""Tests for Individual & Business subscriptions and the 10-user Business Admin seat limit."""

import httpx
import pytest

from app.admin.alerts import get_alert_engine
from app.admin.monitor import get_performance_monitor
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import USER_CSRF_HEADER, CustomerPublic, get_customer_auth_store
from app.api.v1.public_site import _eligible_member_email
from app.core.config import get_settings
from app.main import app
from app.microservices.client import ServiceClient, ServiceRegistry
from app.microservices.config import get_microservices_settings
from services.billing_tax.main import create_app as create_billing_app
from services.public_site.main import create_app as create_public_site_app


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    )


async def _register(client: httpx.AsyncClient, name: str, email: str) -> str:
    resp = await client.post(
        "/api/v1/public/auth/register",
        json={
            "display_name": name,
            "email": email,
            "password": "Strong!Password123",
            "accepted_terms": True,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["csrf_token"]


@pytest.mark.asyncio
async def test_individual_locks_one_user_and_business_caps_ten_added_users(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_performance_monitor().reset()
    get_alert_engine().reset()
    get_customer_auth_store().reset_all()

    async with (
        _client() as ind_client,
        _client() as admin_client,
        _client() as member_client,
        _client() as outsider_client,
    ):
        # Individual plan forces 1 user and rejects member management (400)
        csrf_ind = await _register(ind_client, "Solo Dev", "solo-plan@example.org")
        r_ind = await ind_client.post(
            "/api/v1/public/subscribe",
            json={
                "org_id": "solo-org",
                "org_name": "Solo Org",
                "contact_email": "solo-plan@example.org",
                "plan_tier": "individual",
                "country_code": "US",
                "seats": 5,  # client tries to raise seats -> server clamps to 1
                "billing_cycle": "monthly",
                "platform": "both",
                "card_brand": "visa",
                "accepted_terms": True,
                "accepted_trial_terms": True,
            },
            headers={USER_CSRF_HEADER: csrf_ind},
        )
        assert r_ind.status_code == 201
        ind_data = r_ind.json()
        assert ind_data["seats"] == 1
        assert ind_data["max_member_users"] == 0
        assert (
            await ind_client.post(
                f"/api/v1/public/subscriptions/{ind_data['subscription_id']}/members",
                json={"email": "extra@example.org"},
                headers={USER_CSRF_HEADER: csrf_ind},
            )
        ).status_code == 400

        # Old plan tiers rejected (422)
        assert (
            await ind_client.post(
                "/api/v1/public/quote",
                json={"plan_tier": "team_flat", "country_code": "US", "seats": 1},
            )
        ).status_code == 422
        assert (
            await ind_client.post(
                "/api/v1/public/quote",
                json={"plan_tier": "enterprise_vpc", "country_code": "US", "seats": 1},
            )
        ).status_code == 422

        # Business Admin subscribes to 1 Business subscription ($150, 10 total users = 1 admin + 9 added)
        csrf_admin = await _register(admin_client, "Biz Admin", "biz-admin@acme.test")
        r_biz = await admin_client.post(
            "/api/v1/public/subscribe",
            json={
                "org_id": "acme-biz-10",
                "org_name": "Acme Business",
                "contact_email": "biz-admin@acme.test",
                "plan_tier": "business",
                "country_code": "US",
                "seats": 1,
                "billing_cycle": "monthly",
                "platform": "both",
                "card_brand": "mastercard",
                "card_last4": "4242",
                "accepted_terms": True,
                "accepted_trial_terms": True,
            },
            headers={USER_CSRF_HEADER: csrf_admin},
        )
        assert r_biz.status_code == 201
        biz_sub_id = r_biz.json()["subscription_id"]
        assert r_biz.json()["max_member_users"] == 9
        assert r_biz.json()["total_minor"] == 16000  # US default 0% tax override -> flat $160.00
        # Before payment confirmation, adding seats is blocked (409)
        assert (
            await admin_client.post(
                f"/api/v1/public/subscriptions/{biz_sub_id}/members",
                json={"email": "dev1@acme.test", "display_name": "Dev 1"},
                headers={USER_CSRF_HEADER: csrf_admin},
            )
        ).status_code == 409
        # Confirm payment gateway event -> Business subscription unlocks immediately
        get_admin_store().confirm_subscription_payment(
            biz_sub_id,
            amount_paid_minor=r_biz.json()["total_minor"],
            currency=r_biz.json()["currency"],
            provider="stripe",
            event_id="evt_biz_confirm_1",
        )

        # Admin cannot consume an added-member slot with their own email (422)
        assert (
            await admin_client.post(
                f"/api/v1/public/subscriptions/{biz_sub_id}/members",
                json={"email": "biz-admin@acme.test"},
                headers={USER_CSRF_HEADER: csrf_admin},
            )
        ).status_code == 422

        # Add exactly 9 users (user1..user9; +1 admin = 10 total) -> all 201
        member_ids = []
        for idx in range(1, 10):
            r_add = await admin_client.post(
                f"/api/v1/public/subscriptions/{biz_sub_id}/members",
                json={"email": f"dev{idx}@acme.test", "display_name": f"Dev {idx}"},
                headers={USER_CSRF_HEADER: csrf_admin},
            )
            assert r_add.status_code == 201, r_add.text
            assert r_add.json()["members_count"] == idx
            assert r_add.json()["max_member_users"] == 9
            member_ids.append(r_add.json()["member"]["member_id"])

        # Duplicate rejected (409) & 10th added user (11th total incl. admin) rejected (409)
        assert (
            await admin_client.post(
                f"/api/v1/public/subscriptions/{biz_sub_id}/members",
                json={"email": "DEV1@acme.test"},
                headers={USER_CSRF_HEADER: csrf_admin},
            )
        ).status_code == 409
        r_10 = await admin_client.post(
            f"/api/v1/public/subscriptions/{biz_sub_id}/members",
            json={"email": "dev10@acme.test"},
            headers={USER_CSRF_HEADER: csrf_admin},
        )
        assert r_10.status_code == 409
        assert "10 total users" in r_10.json()["detail"]

        # Outsider IDOR checks: cannot list, add, or remove members on admin's subscription
        csrf_out = await _register(outsider_client, "Outsider", "outsider@other.test")
        assert (
            await outsider_client.get(f"/api/v1/public/subscriptions/{biz_sub_id}/members")
        ).status_code == 404
        assert (
            await outsider_client.post(
                f"/api/v1/public/subscriptions/{biz_sub_id}/members",
                json={"email": "hack@other.test"},
                headers={USER_CSRF_HEADER: csrf_out},
            )
        ).status_code == 404
        assert (
            await outsider_client.delete(
                f"/api/v1/public/subscriptions/{biz_sub_id}/members/{member_ids[0]}",
                headers={USER_CSRF_HEADER: csrf_out},
            )
        ).status_code == 404

        # Added member (dev1@acme.test) inherits macOS + Windows downloads with NO admin/billing leak
        csrf_mem = await _register(member_client, "Dev One", "dev1@acme.test")
        r_ent = await member_client.get("/api/v1/public/account/entitlement")
        assert r_ent.status_code == 200
        ent = r_ent.json()
        assert ent["has_active_subscription"] is True
        assert sorted(ent["allowed_platforms"]) == ["macos", "windows"]
        mem_sub = next(s for s in ent["subscriptions"] if s["subscription_id"] == biz_sub_id)
        assert mem_sub["access_role"] == "member"
        assert mem_sub["card_brand"] is None
        assert mem_sub["card_last4"] is None
        assert mem_sub["total_with_tax_minor"] == 0
        assert (await member_client.get("/api/v1/public/downloads/macos")).status_code == 200
        assert (await member_client.get("/api/v1/public/downloads/windows")).status_code == 200
        # Member cannot manage seats or cancel admin's subscription
        assert (
            await member_client.get(f"/api/v1/public/subscriptions/{biz_sub_id}/members")
        ).status_code == 404
        assert (
            await member_client.post(
                f"/api/v1/public/subscriptions/{biz_sub_id}/cancel",
                headers={USER_CSRF_HEADER: csrf_mem},
            )
        ).status_code == 404

        # Admin removes dev1 -> immediate entitlement revocation and 1 slot frees up
        r_del = await admin_client.delete(
            f"/api/v1/public/subscriptions/{biz_sub_id}/members/{member_ids[0]}",
            headers={USER_CSRF_HEADER: csrf_admin},
        )
        assert r_del.status_code == 200
        assert r_del.json()["members_count"] == 8
        ent_after = (await member_client.get("/api/v1/public/account/entitlement")).json()
        assert ent_after["has_active_subscription"] is False
        assert ent_after["allowed_platforms"] == []
        # Installer package remains publicly downloadable without a subscription
        assert (await member_client.get("/api/v1/public/downloads/macos")).status_code == 200

        # Slot is reusable now for dev10@acme.test
        r_10_ok = await admin_client.post(
            f"/api/v1/public/subscriptions/{biz_sub_id}/members",
            json={"email": "dev10@acme.test"},
            headers={USER_CSRF_HEADER: csrf_admin},
        )
        assert r_10_ok.status_code == 201
        assert r_10_ok.json()["members_count"] == 9


@pytest.mark.asyncio
async def test_business_members_across_split_microservices(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "biz-mesh-secret-0123456789abcdef")
    get_microservices_settings.cache_clear()
    ms_cfg = get_microservices_settings()
    get_customer_auth_store().reset_all()

    ops = AdminOperationsStore()
    billing_app = create_billing_app(store=ops)
    site_reg = ServiceRegistry(settings=ms_cfg)
    site_reg.register(
        ServiceClient(
            "billing-tax",
            "http://billing-tax.internal",
            transport=httpx.ASGITransport(app=billing_app),
            settings=ms_cfg,
            max_retries_get=0,
        )
    )
    site_app = create_public_site_app(registry=site_reg)
    assert get_settings() is not None

    async with (
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=site_app), base_url="http://site.local"
        ) as admin_c,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=site_app), base_url="http://site.local"
        ) as mem_c,
    ):
        csrf_a = await _register(admin_c, "Mesh Admin", "madmin@meshbiz.test")
        r_sub = await admin_c.post(
            "/api/v1/public/subscribe",
            json={
                "org_id": "mesh-biz",
                "org_name": "Mesh Business",
                "contact_email": "madmin@meshbiz.test",
                "plan_tier": "business",
                "country_code": "US",
                "seats": 2,  # 2 Business subscriptions -> 20 total users (1 admin + 19 added)
                "billing_cycle": "monthly",
                "platform": "both",
                "card_brand": "visa",
                "accepted_terms": True,
                "accepted_trial_terms": True,
            },
            headers={USER_CSRF_HEADER: csrf_a},
        )
        assert r_sub.status_code == 201
        sub_id = r_sub.json()["subscription_id"]
        assert r_sub.json()["max_member_users"] == 19
        # Confirm payment gateway event inside billing store before seat management
        ops.confirm_subscription_payment(
            sub_id,
            amount_paid_minor=r_sub.json()["total_minor"],
            currency=r_sub.json()["currency"],
            provider="stripe",
            event_id="evt_mesh_biz_confirm_1",
        )

        r_add = await admin_c.post(
            f"/api/v1/public/subscriptions/{sub_id}/members",
            json={"email": "mdev@meshbiz.test", "display_name": "Mesh Dev"},
            headers={USER_CSRF_HEADER: csrf_a},
        )
        assert r_add.status_code == 201
        mem_id = r_add.json()["member"]["member_id"]

        r_list = await admin_c.get(f"/api/v1/public/subscriptions/{sub_id}/members")
        assert r_list.status_code == 200 and r_list.json()["members_count"] == 1

        await _register(mem_c, "Mesh Dev", "mdev@meshbiz.test")
        assert (await mem_c.get("/api/v1/public/downloads/macos")).status_code == 200

        r_rem = await admin_c.delete(
            f"/api/v1/public/subscriptions/{sub_id}/members/{mem_id}",
            headers={USER_CSRF_HEADER: csrf_a},
        )
        assert r_rem.status_code == 200 and r_rem.json()["members_count"] == 0
        mem_ent_after = (await mem_c.get("/api/v1/public/account/entitlement")).json()
        assert mem_ent_after["has_active_subscription"] is False
        assert (await mem_c.get("/api/v1/public/downloads/macos")).status_code == 200
    await site_reg.aclose_all()
    get_microservices_settings.cache_clear()


def test_production_requires_verified_email_for_business_seat(monkeypatch):
    from datetime import datetime, timezone

    unverified = CustomerPublic(
        user_id="usr-u1",
        display_name="Unverified",
        email="dev@acme.test",
        email_verified=False,
        created_at=datetime.now(timezone.utc),
    )
    verified = unverified.model_copy(update={"email_verified": True})

    monkeypatch.setenv("ENVIRONMENT", "test")
    get_settings.cache_clear()
    assert _eligible_member_email(unverified) == "dev@acme.test"

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("IAP_AUDIENCE", "/projects/1/global/backendServices/2")
    monkeypatch.setenv("ANALYTICS_PSEUDONYM_KEY", "a" * 64)
    monkeypatch.setenv("ADMIN_EMAILS", '["admin@example.com"]')
    monkeypatch.setenv("ALLOWED_HOSTED_DOMAINS", '["example.com"]')
    monkeypatch.setenv("ALLOWED_CORS_ORIGINS", '["https://example.com"]')
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "false")
    get_settings.cache_clear()
    try:
        assert _eligible_member_email(unverified) is None
        assert _eligible_member_email(verified) == "dev@acme.test"
    finally:
        monkeypatch.setenv("ENVIRONMENT", "test")
        get_settings.cache_clear()
