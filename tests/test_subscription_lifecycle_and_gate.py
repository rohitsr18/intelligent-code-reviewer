"""Principal-SDET tests for Individual org-free checkout, password change, non-refundable cancel,
period-end expiration, downloaded launcher verification, and fail-closed subscription gating.
"""

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.admin.downloads import build_platform_package
from app.admin.models import SubscriptionCreateRequest, SubscriptionStatus
from app.admin.oauth import OAuthIdentity
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import (
    USER_CSRF_HEADER,
    USER_SESSION_COOKIE,
    CustomerAuthStore,
    get_customer_auth_store,
)
from app.core.config import get_settings
from app.main import app


def _reset_stores(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[CustomerAuthStore, AdminOperationsStore]:
    auth_store = CustomerAuthStore()
    ops_store = AdminOperationsStore()
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("SUBSCRIPTION_ENFORCEMENT_ENABLED", "true")
    get_settings.cache_clear()
    app.dependency_overrides[get_customer_auth_store] = lambda: auth_store
    app.dependency_overrides[get_admin_store] = lambda: ops_store
    monkeypatch.setattr("app.api.v1.public_site.get_customer_auth_store", lambda: auth_store)
    monkeypatch.setattr("app.auth.subscription_gate.get_customer_auth_store", lambda: auth_store)
    monkeypatch.setattr("app.auth.subscription_gate.get_admin_store", lambda: ops_store)
    return auth_store, ops_store


def _clear_overrides() -> None:
    app.dependency_overrides.clear()
    get_settings.cache_clear()


@pytest.mark.asyncio
async def test_individual_requires_no_org_while_business_requires_org(monkeypatch):
    _reset_stores(monkeypatch)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            reg = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Solo Dev",
                    "email": "solo@example.com",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg.status_code == 201
            csrf = reg.json()["csrf_token"]

            # Individual plan succeeds with NO org_id or org_name
            ind = await c.post(
                "/api/v1/public/subscribe",
                headers={USER_CSRF_HEADER: csrf},
                json={
                    "contact_email": "solo@example.com",
                    "plan_tier": "individual",
                    "country_code": "US",
                    "billing_cycle": "monthly",
                    "card_brand": "visa",
                    "accepted_terms": True,
                    "accepted_trial_terms": True,
                },
            )
            assert ind.status_code == 201, ind.text
            assert ind.json()["org_id"].startswith("ind-usr-")

            # Business plan STILL rejects missing org_id / org_name
            biz_bad = await c.post(
                "/api/v1/public/subscribe",
                headers={USER_CSRF_HEADER: csrf},
                json={
                    "contact_email": "solo@example.com",
                    "plan_tier": "business",
                    "country_code": "US",
                    "billing_cycle": "monthly",
                    "card_brand": "visa",
                    "accepted_terms": True,
                    "accepted_trial_terms": True,
                },
            )
            assert biz_bad.status_code == 422
    finally:
        _clear_overrides()


@pytest.mark.asyncio
async def test_customer_change_password_lockout_and_session_rotation(monkeypatch):
    auth_store, _ = _reset_stores(monkeypatch)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            # Unauthenticated rejected
            unauth = await c.post(
                "/api/v1/public/auth/change-password",
                json={
                    "current_password": "OldPassword#123",
                    "new_password": "NewPassword#456",
                    "confirm_password": "NewPassword#456",
                },
            )
            assert unauth.status_code == 401

            reg = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Alex",
                    "email": "alex@example.com",
                    "password": "OldPassword#123",
                    "confirm_password": "OldPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg.status_code == 201
            assert reg.json()["user"]["has_password"] is True
            csrf1 = reg.json()["csrf_token"]
            cookie1 = c.cookies.get(USER_SESSION_COOKIE)

            # Create a second session (simulating another device)
            other_tok, _, _ = auth_store.authenticate(
                "alex@example.com", "OldPassword#123", client_ip="10.0.0.9"
            )
            assert auth_store.get_session(other_tok) is not None

            # Missing CSRF rejected on cookie mutation
            no_csrf = await c.post(
                "/api/v1/public/auth/change-password",
                json={
                    "current_password": "OldPassword#123",
                    "new_password": "NewPassword#456",
                    "confirm_password": "NewPassword#456",
                },
            )
            assert no_csrf.status_code == 403

            # Wrong current password rejected
            bad_cur = await c.post(
                "/api/v1/public/auth/change-password",
                headers={USER_CSRF_HEADER: csrf1},
                json={
                    "current_password": "WrongPassword#000",
                    "new_password": "NewPassword#456",
                    "confirm_password": "NewPassword#456",
                },
            )
            assert bad_cur.status_code == 401

            # Same password rejected
            same_pw = await c.post(
                "/api/v1/public/auth/change-password",
                headers={USER_CSRF_HEADER: csrf1},
                json={
                    "current_password": "OldPassword#123",
                    "new_password": "OldPassword#123",
                    "confirm_password": "OldPassword#123",
                },
            )
            assert same_pw.status_code == 422

            # Success rotates current cookie + CSRF and revokes other device session
            ok = await c.post(
                "/api/v1/public/auth/change-password",
                headers={USER_CSRF_HEADER: csrf1},
                json={
                    "current_password": "OldPassword#123",
                    "new_password": "NewPassword#456",
                    "confirm_password": "NewPassword#456",
                },
            )
            assert ok.status_code == 200, ok.text
            assert ok.json()["other_sessions_revoked"] == 1
            csrf2 = ok.json()["csrf_token"]
            assert csrf2 != csrf1
            assert c.cookies.get(USER_SESSION_COOKIE) != cookie1
            assert auth_store.get_session(other_tok) is None

            # Old password rejected, new password succeeds
            old_login = await c.post(
                "/api/v1/public/auth/login",
                json={"identifier": "alex@example.com", "password": "OldPassword#123"},
            )
            assert old_login.status_code == 401
            new_login = await c.post(
                "/api/v1/public/auth/login",
                json={"identifier": "alex@example.com", "password": "NewPassword#456"},
            )
            assert new_login.status_code == 200

            # OAuth-only account can set an initial password without current_password
            oa_tok, oa_csrf, _ = auth_store.oauth_authenticate(
                OAuthIdentity(
                    provider="github",
                    subject="gh-99",
                    email="oauth@example.com",
                    email_verified=True,
                    display_name="OAuth Dev",
                ),
                mode="signup",
            )
            set_pw = await c.post(
                "/api/v1/public/auth/change-password",
                headers={"Authorization": f"Bearer {oa_tok}", USER_CSRF_HEADER: oa_csrf},
                json={
                    "new_password": "FirstPassword#789",
                    "confirm_password": "FirstPassword#789",
                },
            )
            assert set_pw.status_code == 200, set_pw.text
            assert set_pw.json()["user"]["has_password"] is True
    finally:
        _clear_overrides()


@pytest.mark.asyncio
async def test_non_refundable_cancel_period_end_and_fail_closed_gate(monkeypatch):
    _, ops_store = _reset_stores(monkeypatch)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            # 1) Signed out user CANNOT call service endpoints
            r_unauth = await c.get("/api/v1/review/models")
            assert r_unauth.status_code == 401
            assert r_unauth.json()["detail"]["code"] == "SIGN_IN_REQUIRED"

            reg = await c.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Paid User",
                    "email": "paid@example.com",
                    "password": "StrongPassword#123",
                    "confirm_password": "StrongPassword#123",
                    "accepted_terms": True,
                },
            )
            assert reg.status_code == 201
            uid = reg.json()["user"]["user_id"]
            csrf = reg.json()["csrf_token"]

            # 2) Signed in WITHOUT subscription CANNOT use service endpoints
            r_nosub = await c.get("/api/v1/review/models")
            assert r_nosub.status_code == 402
            assert r_nosub.json()["detail"]["code"] == "SUBSCRIPTION_REQUIRED"

            # 3) Active paid & gateway-confirmed subscription unlocks full service
            period_end = datetime.now(timezone.utc) + timedelta(days=20)
            sub = ops_store.create_subscription(
                SubscriptionCreateRequest(
                    plan_tier="individual",
                    status=SubscriptionStatus.PENDING_PAYMENT,
                    country_code="US",
                    monthly_amount_cents=2400,
                    owner_user_id=uid,
                    current_period_end=period_end,
                    auto_renew=True,
                ),
                contact_email="paid@example.com",
            )
            # Still locked until payment gateway confirms!
            r_pending = await c.get("/api/v1/review/models")
            assert r_pending.status_code == 402
            assert r_pending.json()["detail"]["code"] == "PAYMENT_PENDING"

            sub, outcome = ops_store.confirm_subscription_payment(
                sub.subscription_id,
                amount_paid_minor=sub.total_with_tax_minor,
                currency=sub.currency,
                provider="stripe",
                event_id="evt_paid_sub_1",
            )
            assert outcome == "confirmed" and sub is not None
            r_ok = await c.get("/api/v1/review/models")
            assert r_ok.status_code == 200

            # Device-token Bearer login works for downloaded CLI/desktop apps
            dt = await c.post(
                "/api/v1/public/auth/device-token",
                json={"identifier": "paid@example.com", "password": "StrongPassword#123"},
            )
            assert dt.status_code == 200
            bearer = dt.json()["access_token"]
            r_bearer = await c.get(
                "/api/v1/review/models", headers={"Authorization": f"Bearer {bearer}"}
            )
            assert r_bearer.status_code == 200

            # 4) Cancel active charged subscription -> NO refund, stays ACTIVE until period_end
            cancel = await c.post(
                f"/api/v1/public/subscriptions/{sub.subscription_id}/cancel",
                headers={USER_CSRF_HEADER: csrf},
            )
            assert cancel.status_code == 200, cancel.text
            body = cancel.json()
            assert body["status"] == "active"
            assert body["cancel_at_period_end"] is True
            assert body["auto_renew"] is False
            assert body["refund_amount_minor"] == 0
            assert body["non_refundable"] is True
            assert "non-refundable" in body["message"]

            # Still allowed during remaining paid period, with amber notice in entitlement
            assert (await c.get("/api/v1/review/models")).status_code == 200
            assert (await c.get("/api/v1/public/downloads/macos")).status_code == 200
            ent_active = (await c.get("/api/v1/public/account/entitlement")).json()
            assert ent_active["has_active_subscription"] is True
            assert "non-refundable" in ent_active["notification_message"]

            # 5) Once period ends -> immediately EXPIRED, blocked with 402 SUBSCRIPTION_EXPIRED
            past_end = datetime.now(timezone.utc) - timedelta(seconds=5)
            with ops_store._lock:
                cur = ops_store._subscriptions[sub.subscription_id]
                ops_store._subscriptions[sub.subscription_id] = cur.model_copy(
                    update={"current_period_end": past_end}
                )
            r_exp = await c.get(
                "/api/v1/review/models", headers={"Authorization": f"Bearer {bearer}"}
            )
            assert r_exp.status_code == 402
            assert r_exp.json()["detail"]["code"] == "SUBSCRIPTION_EXPIRED"
            assert "ended" in r_exp.json()["detail"]["message"]

            # Bootstrap package remains downloadable, while service & entitlement stay expired
            assert (await c.get("/api/v1/public/downloads/macos")).status_code == 200
            ent_exp = (await c.get("/api/v1/public/account/entitlement")).json()
            assert ent_exp["has_active_subscription"] is False
            assert ent_exp["subscription_ended"] is True
            assert "Subscribe again" in ent_exp["notification_message"]

            # GDPR privacy export remains accessible even after subscription expires
            assert (
                await c.get(
                    "/api/v1/privacy/export",
                    headers={"x-mock-user-id": uid, "x-mock-user-email": "paid@example.com"},
                )
            ).status_code == 200
    finally:
        _clear_overrides()


def test_downloaded_packages_include_live_subscription_verifier():
    for plat, script_name in (("macos", "run-codeclap.sh"), ("windows", "run-codeclap.ps1")):
        zip_bytes, _fname, _sha = build_platform_package(
            platform=plat,
            app_version="1.0.0",
            subscription_id="sub-abc123",
            plan_tier="individual",
        )
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            assert "verify_subscription.py" in names
            assert script_name in names
            verifier = zf.read("verify_subscription.py").decode("utf-8")
            compile(verifier, "verify_subscription.py", "exec")
            script = zf.read(script_name).decode("utf-8")
            assert "verify_subscription.py" in script
            assert "SUBSCRIPTION_ENFORCEMENT_ENABLED" in script
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            assert manifest["requires_active_subscription"] is True
