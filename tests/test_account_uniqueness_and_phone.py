"""Tests for account uniqueness (email/phone), phone update/remove rules, and immutable email."""

import httpx
import pytest

from app.admin.auth import AdminAuthError, AdminAuthStore, AdminUserCreateRequest
from app.admin.oauth import OAuthIdentity
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import (
    USER_CSRF_HEADER,
    CustomerAuthStore,
    get_customer_auth_store,
)
from app.core.config import get_settings
from app.main import app
from app.microservices.config import get_microservices_settings
from services.public_site.main import create_app as create_public_site_app


def _setup(monkeypatch: pytest.MonkeyPatch) -> tuple[CustomerAuthStore, AdminOperationsStore]:
    auth_store = CustomerAuthStore()
    ops_store = AdminOperationsStore()
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_settings.cache_clear()
    app.dependency_overrides[get_customer_auth_store] = lambda: auth_store
    app.dependency_overrides[get_admin_store] = lambda: ops_store
    monkeypatch.setattr("app.api.v1.public_site.get_customer_auth_store", lambda: auth_store)
    return auth_store, ops_store


def _teardown() -> None:
    app.dependency_overrides.clear()
    get_settings.cache_clear()


@pytest.mark.asyncio
async def test_duplicate_email_and_phone_blocked_on_register_and_oauth(monkeypatch):
    auth_store, _ = _setup(monkeypatch)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            r1 = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Alice",
                    "email": "Alice@Example.com",
                    "phone": "+1 (415) 555-0199",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert r1.status_code == 201
            assert r1.json()["user"]["email_mutable"] is False

            # Same email with different case -> 409
            r_dup_email = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Alice Two",
                    "email": "  alice@example.com  ",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert r_dup_email.status_code == 409

            # Same phone with different formatting -> 409
            for fmt in ("14155550199", "+1-415-555-0199", "1 415 555 0199"):
                r_dup_ph = await c.post(
                    "/api/v1/public/auth/register",
                    json={
                        "display_name": "Bob",
                        "email": "bob-unique@example.com",
                        "phone": fmt,
                        "password": "StrongPassword#123",
                        "confirm_password": "StrongPassword#123",
                        "accepted_terms": True,
                    },
                )
                assert r_dup_ph.status_code == 409, fmt

            # OAuth signup with duplicate email -> 409
            with pytest.raises(Exception) as exc:
                auth_store.oauth_authenticate(
                    OAuthIdentity(
                        provider="google",
                        subject="goog-dup-1",
                        email="alice@example.com",
                        email_verified=True,
                        display_name="Alice OAuth",
                    ),
                    mode="signup",
                )
            assert "already exists" in str(exc.value).lower()
    finally:
        _teardown()


@pytest.mark.asyncio
async def test_phone_update_release_uniqueness_and_email_immutable(monkeypatch):
    _setup(monkeypatch)
    try:
        async with (
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as user_a,
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as user_b,
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as phone_only,
        ):
            reg_a = await user_a.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "User A",
                    "email": "usera@example.com",
                    "phone": "+1 415 555 0101",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg_a.status_code == 201
            csrf_a = reg_a.json()["csrf_token"]

            reg_b = await user_b.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "User B",
                    "email": "userb@example.com",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg_b.status_code == 201
            csrf_b = reg_b.json()["csrf_token"]

            # Missing CSRF rejected on phone mutations
            assert (
                await user_b.put("/api/v1/public/auth/phone", json={"phone": "+1 415 555 0102"})
            ).status_code == 403
            assert (await user_a.delete("/api/v1/public/auth/phone")).status_code == 403

            # Extra email field on phone update is strictly rejected (422)
            assert (
                await user_a.put(
                    "/api/v1/public/auth/phone",
                    headers={USER_CSRF_HEADER: csrf_a},
                    json={"phone": "+1 415 555 0109", "email": "hacked@example.com"},
                )
            ).status_code == 422

            # Email change endpoint is ALWAYS forbidden (403)
            r_email = await user_a.put(
                "/api/v1/public/auth/email",
                headers={USER_CSRF_HEADER: csrf_a},
                json={"email": "new@example.com"},
            )
            assert r_email.status_code == 403
            assert (await user_a.get("/api/v1/public/auth/me")).json()["user"][
                "email"
            ] == "usera@example.com"

            # User B CANNOT claim User A's active phone number (even with different formatting)
            r_conflict = await user_b.put(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_b},
                json={"phone": "1-415-555-0101"},
            )
            assert r_conflict.status_code == 409

            # User A updates phone to a new number -> old number is released immediately!
            r_upd = await user_a.put(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_a},
                json={"phone": "+91 98765 43210"},
            )
            assert r_upd.status_code == 200
            assert r_upd.json()["user"]["phone_masked"] == "***3210"

            # User B can now claim the released old number (+14155550101)
            r_claim = await user_b.put(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_b},
                json={"phone": "+14155550101"},
            )
            assert r_claim.status_code == 200
            assert r_claim.json()["user"]["phone_masked"] == "***0101"

            # User A removes phone number -> User B can claim +91 98765 43210 only AFTER removal
            r_blocked_new = await user_b.put(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_b},
                json={"phone": "+919876543210"},
            )
            assert r_blocked_new.status_code == 409

            r_rem = await user_a.delete(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_a},
            )
            assert r_rem.status_code == 200
            assert r_rem.json()["user"]["phone_masked"] is None

            r_claim_after = await user_b.put(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_b},
                json={"phone": "+91 98765 43210"},
            )
            assert r_claim_after.status_code == 200
            assert r_claim_after.json()["user"]["phone_masked"] == "***3210"

            # User B can now sign in with the newly claimed phone number
            r_login_ph = await user_b.post(
                "/api/v1/public/auth/login",
                json={"identifier": "+919876543210", "password": "StrongPassword#123"},
            )
            assert r_login_ph.status_code == 200

            # Phone-only user (no email, no OAuth) CANNOT remove sole phone identifier (409)
            reg_ph = await phone_only.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Phone Only",
                    "phone": "+1 415 555 0999",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg_ph.status_code == 201
            csrf_ph = reg_ph.json()["csrf_token"]
            r_rem_sole = await phone_only.delete(
                "/api/v1/public/auth/phone",
                headers={USER_CSRF_HEADER: csrf_ph},
            )
            assert r_rem_sole.status_code == 409
    finally:
        _teardown()


@pytest.mark.asyncio
async def test_public_site_microservice_phone_and_email_rules_and_admin_uniqueness(monkeypatch):
    auth_store, _ = _setup(monkeypatch)
    get_microservices_settings.cache_clear()
    site_app = create_public_site_app()
    site_app.dependency_overrides[get_customer_auth_store] = lambda: auth_store
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=site_app), base_url="http://site.local"
        ) as c:
            reg = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Ms User",
                    "email": "msuser@example.com",
                    "phone": "+1 415 555 0777",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg.status_code == 201
            csrf = reg.json()["csrf_token"]
            assert (
                await c.put(
                    "/api/v1/public/auth/email",
                    headers={USER_CSRF_HEADER: csrf},
                    json={"email": "other@example.com"},
                )
            ).status_code == 403
            assert (
                await c.delete("/api/v1/public/auth/phone", headers={USER_CSRF_HEADER: csrf})
            ).status_code == 200
            assert (
                await c.put(
                    "/api/v1/public/auth/phone",
                    headers={USER_CSRF_HEADER: csrf},
                    json={"phone": "+1 415 555 0888"},
                )
            ).status_code == 200

        # Admin store also enforces unique email and phone
        adm_store = AdminAuthStore()
        adm_store.create_user(
            AdminUserCreateRequest(
                display_name="Adm1",
                email="adm@example.com",
                phone="+1 415 555 0222",
                password="StrongPassword#123",
            )
        )
        with pytest.raises(AdminAuthError) as e_em:
            adm_store.create_user(
                AdminUserCreateRequest(
                    display_name="Adm2",
                    email="ADM@example.com",
                    password="StrongPassword#123",
                )
            )
        assert e_em.value.status_code == 409
        with pytest.raises(AdminAuthError) as e_ph:
            adm_store.create_user(
                AdminUserCreateRequest(
                    display_name="Adm3",
                    email="adm3@example.com",
                    phone="14155550222",
                    password="StrongPassword#123",
                )
            )
        assert e_ph.value.status_code == 409
    finally:
        get_microservices_settings.cache_clear()
        _teardown()
