"""Regression tests for Branch 69 security audit remediation (Login Abuse, IDOR, RBAC, RLS)."""

from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app.admin.auth import (
    AdminAccessRole,
    AdminAuthError,
    AdminAuthStore,
    AdminUserCreateRequest,
    get_admin_auth_store,
)
from app.admin.captcha import verify_captcha_if_required
from app.admin.models import SubscriptionCreateRequest, SubscriptionStatus
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import get_customer_auth_store
from app.core.config import get_settings
from app.core.rate_limiter import rate_limiter
from app.main import app
from services.billing_tax.main import create_app as create_billing_app


@pytest.mark.asyncio
async def test_public_login_and_catalog_work_with_iap_enabled_and_stop_mock_id_rotation(
    monkeypatch,
):
    monkeypatch.setenv("ENVIRONMENT", "test")
    rate_limiter.reset()
    get_customer_auth_store().reset_all()
    settings = get_settings()
    orig_iap = settings.iap_enabled
    orig_aud = settings.iap_audience
    orig_mock = settings.enable_mock_auth
    orig_auth_rl = settings.auth_rate_limit_per_minute
    try:
        settings.iap_enabled = True
        settings.iap_audience = "/projects/1/global/backendServices/1"
        settings.enable_mock_auth = True
        settings.auth_rate_limit_per_minute = 3

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as client:
            # Public catalog works without IAP header
            assert (await client.get("/api/v1/public/catalog")).status_code == 200
            # Rotating x-mock-user-id MUST NOT bypass IP-based auth rate limit
            statuses = []
            for i in range(4):
                r = await client.post(
                    "/api/v1/public/auth/login",
                    json={"identifier": "nobody@example.com", "password": "Bad!Password123"},
                    headers={"x-mock-user-id": f"attacker-{i}"},
                )
                statuses.append(r.status_code)
            assert statuses == [401, 401, 401, 429]
    finally:
        settings.iap_enabled = orig_iap
        settings.iap_audience = orig_aud
        settings.enable_mock_auth = orig_mock
        settings.auth_rate_limit_per_minute = orig_auth_rl
        rate_limiter.reset()
        get_customer_auth_store().reset_all()


@pytest.mark.asyncio
async def test_captcha_fails_closed_when_required():
    settings = get_settings()
    orig_req = settings.captcha_required
    orig_sec = settings.captcha_secret_key
    try:
        settings.captcha_required = True
        settings.captcha_secret_key = None
        with pytest.raises(Exception) as mis:
            await verify_captcha_if_required("tok")
        assert getattr(mis.value, "status_code", None) == 503

        settings.captcha_secret_key = SecretStr("test-secret-key")
        with pytest.raises(Exception) as miss:
            await verify_captcha_if_required("")
        assert getattr(miss.value, "status_code", None) == 403
    finally:
        settings.captcha_required = orig_req
        settings.captcha_secret_key = orig_sec


@pytest.mark.asyncio
async def test_ip_scoped_lockout_and_uniform_forgot_password_response():
    store = AdminAuthStore(otp_sender=lambda _c, _d, _o: None)
    pw = "ValidAdmin!Pass1"
    store.create_user(
        AdminUserCreateRequest(
            display_name="Owner",
            email="owner@company.local",
            password=pw,
            access_role=AdminAccessRole.SUPER_ADMIN,
        )
    )
    # Attacker IP locks only (attacker_ip, user_id), NOT legitimate IP
    for _ in range(5):
        with pytest.raises(AdminAuthError):
            store.authenticate("owner@company.local", "Wrong!Pass123", client_ip="203.0.113.9")
    with pytest.raises(AdminAuthError) as exc_blk:
        store.authenticate("owner@company.local", pw, client_ip="203.0.113.9")
    assert exc_blk.value.status_code == 429
    _, _, usr = store.authenticate("owner@company.local", pw, client_ip="198.51.100.7")
    assert usr.email == "owner@company.local"

    # Identical keys for existing vs unknown email on forgot-password (zero channel leak)
    r_exists = await store.request_password_reset_otp(
        "owner@company.local", client_ip="198.51.100.7"
    )
    r_missing = await store.request_password_reset_otp(
        "ghost@company.local", client_ip="198.51.100.7"
    )
    assert set(r_exists.keys()) == set(r_missing.keys()) == {"message", "expires_in_seconds"}


@pytest.mark.asyncio
async def test_invalid_bearer_fails_closed_and_billing_read_requires_billing_view(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    rate_limiter.reset()
    auth_store = get_admin_auth_store()
    auth_store.reset_all()

    auth_store.create_user(
        AdminUserCreateRequest(
            display_name="Perf",
            email="perf@company.local",
            password="Perf!Password123",
            access_role=AdminAccessRole.PERF_ENGINEER,
        )
    )
    auth_store.create_user(
        AdminUserCreateRequest(
            display_name="Support",
            email="sup@company.local",
            password="Sup!Password1234",
            access_role=AdminAccessRole.SUPPORT_VIEWER,
        )
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    ) as client:
        # Invalid Bearer MUST return 401 instead of falling through to mock admin header!
        r_bad = await client.get(
            "/api/v1/admin/overview",
            headers={
                "Authorization": "Bearer revoked-or-forged-token",
                "x-mock-user-email": "admin@company.local",
                "x-mock-user-role": "admin",
            },
        )
        assert r_bad.status_code == 401

        perf_tok, _, _ = auth_store.authenticate("perf@company.local", "Perf!Password123")
        sup_tok, _, _ = auth_store.authenticate("sup@company.local", "Sup!Password1234")
        for tok in (perf_tok, sup_tok):
            assert (
                await client.get(
                    "/api/v1/admin/subscriptions",
                    headers={"Authorization": f"Bearer {tok}"},
                )
            ).status_code == 403
            assert (
                await client.get(
                    "/api/v1/admin/payments",
                    headers={"Authorization": f"Bearer {tok}"},
                )
            ).status_code == 403
    auth_store.reset_all()
    rate_limiter.reset()


@pytest.mark.asyncio
async def test_billing_idempotency_is_owner_scoped_and_review_gate_ignores_spoofed_org_id(
    monkeypatch,
):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    rate_limiter.reset()
    mem = AdminOperationsStore()
    b_app = create_billing_app(store=mem)
    payload = {
        "org_id": "shared-org",
        "org_name": "Shared Org",
        "contact_email": "alice@example.com",
        "plan_tier": "individual",
        "country_code": "US",
        "seats": 1,
        "billing_cycle": "monthly",
        "accepted_terms": True,
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=b_app), base_url="http://billing-tax.internal"
    ) as bc:
        # Missing X-Customer-User-Id rejected with 400
        assert (await bc.post("/internal/v1/subscribe", json=payload)).status_code == 400

        r_a = await bc.post(
            "/internal/v1/subscribe",
            json=payload,
            headers={"X-Customer-User-Id": "user-a", "Idempotency-Key": "idem-same-key-01"},
        )
        r_b = await bc.post(
            "/internal/v1/subscribe",
            json=dict(payload, contact_email="bob@example.com"),
            headers={"X-Customer-User-Id": "user-b", "Idempotency-Key": "idem-same-key-01"},
        )
        assert r_a.status_code == 201 and r_b.status_code == 201
        assert r_b.json()["duplicate"] is False
        assert r_a.json()["subscription_id"] != r_b.json()["subscription_id"]

        # Query-layer owner filter returns only caller's rows
        subs_a = (
            await bc.get("/internal/v1/subscriptions", params={"owner_user_id": "user-a"})
        ).json()
        assert len(subs_a) == 1 and subs_a[0]["owner_user_id"] == "user-a"

    # Review subscription gate ignores attacker subscription whose org_id == victim user_id
    settings = get_settings()
    orig_enforce = settings.subscription_enforcement_enabled
    try:
        settings.subscription_enforcement_enabled = True
        spoofed = get_admin_store().create_subscription(
            SubscriptionCreateRequest(
                org_id="victim-user-99",
                org_name="Spoofed Org",
                plan_tier="individual",
                status=SubscriptionStatus.PENDING_PAYMENT,
                monthly_amount_cents=1900,
                owner_user_id="attacker-user-1",
            )
        )
        get_admin_store().confirm_subscription_payment(
            spoofed.subscription_id,
            amount_paid_minor=spoofed.total_with_tax_minor,
            currency=spoofed.currency,
            provider="stripe",
            event_id="evt_spoof_confirmed_1",
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as client:
            # Spoofed mock header without customer session is rejected fail-closed (401).
            r_spoof = await client.post(
                "/api/v1/review/submit",
                json={"code": "def f(): return 1\n", "language": "python"},
                headers={"x-mock-user-id": "victim-user-99", "x-mock-user-email": "v@example.com"},
            )
            assert r_spoof.status_code == 401
            # Real signed-in user without ownership still hits 402 despite matching org_id.
            reg_v = await client.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Victim",
                    "email": "victim99@example.com",
                    "password": "Victim!Password123",
                    "accepted_terms": True,
                },
            )
            assert reg_v.status_code == 201
            r_rev = await client.post(
                "/api/v1/review/submit",
                json={"code": "def f(): return 1\n", "language": "python"},
                headers={"X-User-CSRF": reg_v.json()["csrf_token"]},
            )
            assert r_rev.status_code == 402
            # Real signed-in paying customer with gateway-confirmed subscription succeeds (201).
            paid_sub = get_admin_store().create_subscription(
                SubscriptionCreateRequest(
                    plan_tier="individual",
                    status=SubscriptionStatus.PENDING_PAYMENT,
                    monthly_amount_cents=1900,
                    owner_user_id=reg_v.json()["user"]["user_id"],
                )
            )
            get_admin_store().confirm_subscription_payment(
                paid_sub.subscription_id,
                amount_paid_minor=paid_sub.total_with_tax_minor,
                currency=paid_sub.currency,
                provider="stripe",
                event_id="evt_paid_submit_1",
            )
            r_paid = await client.post(
                "/api/v1/review/submit",
                json={"code": "def f(): return 1\n", "language": "python", "tier1_only": True},
                headers={"X-User-CSRF": reg_v.json()["csrf_token"]},
            )
            assert r_paid.status_code == 201
    finally:
        settings.subscription_enforcement_enabled = orig_enforce
        rate_limiter.reset()


def test_rls_rules_and_terraform_guardrails_present():
    rules = Path("firestore.rules").read_text(encoding="utf-8")
    assert "allow read, write: if false;" in rules
    assert "google_firebaserules_ruleset" in Path("terraform/firestore.tf").read_text(
        encoding="utf-8"
    )
    assert "precondition" in Path("terraform/iam.tf").read_text(encoding="utf-8")
    assert "CREATE OR REPLACE ROW ACCESS POLICY" in Path(
        "sql/security/bq_row_access_policies.sql"
    ).read_text(encoding="utf-8")
    pg_ddl = Path("sql/security/postgres_rls_schema.sql").read_text(encoding="utf-8")
    assert "ENABLE ROW LEVEL SECURITY" in pg_ddl and "FORCE ROW LEVEL SECURITY" in pg_ddl
