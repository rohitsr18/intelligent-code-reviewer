"""Tests for Branch 63: Admin email/phone sign-in, OTP password reset, CSRF & granular RBAC users."""

import httpx
import pytest
from pydantic import SecretStr

from app.admin.alerts import get_alert_engine
from app.admin.auth import (
    ADMIN_CSRF_HEADER,
    ADMIN_SESSION_COOKIE,
    AdminAccessRole,
    AdminAuthError,
    AdminAuthStore,
    AdminUserCreateRequest,
    AdminUserUpdateRequest,
    classify_identifier,
    get_admin_auth_store,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.admin.models import PaymentCreateRequest, PaymentStatus
from app.admin.store import get_admin_store
from app.core.config import get_settings
from app.main import app


def test_password_pbkdf2_hashing_and_identifier_normalization():
    pw = "Strong!Pass123"
    hashed = hash_password(pw)
    assert hashed.startswith("pbkdf2_sha256$600000$") and pw not in hashed
    assert verify_password(pw, hashed) is True
    assert verify_password("Wrong!Pass123", hashed) is False
    assert verify_password(pw, "bad-hash") is False

    assert classify_identifier("Admin@Example.COM") == ("email", "admin@example.com")
    assert classify_identifier("+91 98765-43210") == ("phone", "+919876543210")
    assert classify_identifier("919876543210") == ("phone", "+919876543210")
    with pytest.raises(ValueError):
        classify_identifier("123")
    with pytest.raises(ValueError):
        validate_password_strength("short")
    with pytest.raises(ValueError):
        validate_password_strength("alllowercaseonly")


@pytest.mark.asyncio
async def test_auth_store_lockout_otp_single_use_and_last_super_admin_guard():
    sent_otps = []
    store = AdminAuthStore(otp_sender=lambda ch, dest, code: sent_otps.append((ch, dest, code)))
    pw1 = "InitSuper!Pass1"
    pw2 = "ResetSuper!Pass2"

    super_user = store.create_user(
        AdminUserCreateRequest(
            display_name="Root Admin",
            email="root@company.local",
            phone="+919876543210",
            password=pw1,
            access_role=AdminAccessRole.SUPER_ADMIN,
        )
    )
    assert super_user.phone_masked == "***3210"

    with pytest.raises(AdminAuthError, match="email"):
        store.create_user(
            AdminUserCreateRequest(display_name="Dup", email="root@company.local", password=pw1)
        )
    with pytest.raises(AdminAuthError, match="phone"):
        store.create_user(
            AdminUserCreateRequest(display_name="Dup2", phone="+919876543210", password=pw1)
        )
    with pytest.raises(AdminAuthError, match="last active Super Admin"):
        store.update_user(super_user.user_id, AdminUserUpdateRequest(is_active=False))
    with pytest.raises(AdminAuthError, match="last active Super Admin"):
        store.delete_user(super_user.user_id)

    for _ in range(5):
        with pytest.raises(AdminAuthError) as exc:
            store.authenticate("+919876543210", "WrongPass!999")
        assert exc.value.status_code == 401
    with pytest.raises(AdminAuthError) as locked_exc:
        store.authenticate("root@company.local", pw1)
    assert locked_exc.value.status_code == 429

    res_unknown = await store.request_password_reset_otp("nobody@company.local")
    assert "If an active account matches" in res_unknown["message"]
    assert len(sent_otps) == 0

    await store.request_password_reset_otp("+919876543210")
    assert len(sent_otps) == 1 and sent_otps[0][0] == "phone"
    otp_code = sent_otps[0][2]
    assert len(otp_code) == 6 and otp_code.isdigit()

    with pytest.raises(AdminAuthError, match="Invalid or expired OTP"):
        store.reset_password_with_otp("+919876543210", "000000", pw2)

    store.reset_password_with_otp("+919876543210", otp_code, pw2)
    with pytest.raises(AdminAuthError, match="Invalid or expired OTP"):
        store.reset_password_with_otp("+919876543210", otp_code, pw2)

    with pytest.raises(AdminAuthError):
        store.authenticate("root@company.local", pw1)
    tok, csrf, usr = store.authenticate("root@company.local", pw2)
    assert usr.user_id == super_user.user_id and len(csrf) > 10
    assert store.get_session(tok) is not None

    await store.request_password_reset_otp("+919876543210")
    await store.request_password_reset_otp("+919876543210")
    with pytest.raises(AdminAuthError) as rl_exc:
        await store.request_password_reset_otp("+919876543210")
    assert rl_exc.value.status_code == 429


def _new_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    )


@pytest.mark.asyncio
async def test_admin_auth_api_csrf_otp_and_granular_rbac_roles(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "false")
    auth_store = get_admin_auth_store()
    auth_store.reset_all()
    get_alert_engine().reset()

    captured_otps = []
    auth_store._otp_sender = lambda ch, dest, code: captured_otps.append((ch, dest, code))

    settings = get_settings()
    orig_em = settings.admin_bootstrap_email
    orig_ph = settings.admin_bootstrap_phone
    orig_pw = settings.admin_bootstrap_password
    orig_must = settings.admin_bootstrap_must_change_password
    try:
        settings.admin_bootstrap_email = "boss@company.local"
        settings.admin_bootstrap_phone = "+15551234567"
        settings.admin_bootstrap_password = SecretStr("Bootstrap!Boss123")
        settings.admin_bootstrap_must_change_password = False

        get_admin_store().record_payment(
            PaymentCreateRequest(
                org_id="rbac-alert-org",
                amount_cents=5000,
                status=PaymentStatus.FAILED,
                external_event_id="evt-rbac-fail-1",
            )
        )

        # Isolated cookie jar per signed-in role
        async with (
            _new_client() as super_c,
            _new_client() as web_c,
            _new_client() as perf_c,
            _new_client() as anon_c,
        ):
            r_bs = await anon_c.get("/api/v1/admin/auth/bootstrap-status")
            assert r_bs.status_code == 200 and r_bs.json()["bootstrapped"] is True

            # Super Admin login via email sets HttpOnly SameSite=Strict cookie + returns CSRF
            r_login = await super_c.post(
                "/api/v1/admin/auth/login",
                json={"identifier": "boss@company.local", "password": "Bootstrap!Boss123"},
            )
            assert r_login.status_code == 200
            set_cookie = r_login.headers.get("set-cookie", "").lower()
            assert "httponly" in set_cookie and "samesite=strict" in set_cookie
            super_csrf = r_login.json()["csrf_token"]
            assert super_c.cookies.get(ADMIN_SESSION_COOKIE)

            # CSRF enforced on cookie-authenticated mutations
            r_no_csrf = await super_c.post(
                "/api/v1/admin/users",
                json={
                    "display_name": "Web Mgr",
                    "email": "web@company.local",
                    "password": "WebMgr!Password1",
                    "access_role": "website_manager",
                },
            )
            assert r_no_csrf.status_code == 403

            # Super Admin creates website_manager, perf_engineer (phone only), and support_viewer
            r_web = await super_c.post(
                "/api/v1/admin/users",
                json={
                    "display_name": "Web Mgr",
                    "email": "web@company.local",
                    "password": "WebMgr!Password1",
                    "access_role": "website_manager",
                },
                headers={ADMIN_CSRF_HEADER: super_csrf},
            )
            assert r_web.status_code == 201
            r_perf = await super_c.post(
                "/api/v1/admin/users",
                json={
                    "display_name": "Perf Eng",
                    "phone": "+919998887776",
                    "password": "PerfEng!Password1",
                    "access_role": "perf_engineer",
                },
                headers={ADMIN_CSRF_HEADER: super_csrf},
            )
            assert r_perf.status_code == 201
            perf_uid = r_perf.json()["user_id"]
            r_sup = await super_c.post(
                "/api/v1/admin/users",
                json={
                    "display_name": "Support",
                    "email": "support@company.local",
                    "password": "Support!Password1",
                    "access_role": "support_viewer",
                },
                headers={ADMIN_CSRF_HEADER: super_csrf},
            )
            assert r_sup.status_code == 201

            # Website Manager: manages billing, BLOCKED from alerts/audit/users
            r_wl = await web_c.post(
                "/api/v1/admin/auth/login",
                json={"identifier": "web@company.local", "password": "WebMgr!Password1"},
            )
            w_csrf = r_wl.json()["csrf_token"]
            assert (
                await web_c.post(
                    "/api/v1/admin/subscriptions",
                    json={
                        "org_id": "wm-org",
                        "org_name": "WM Co",
                        "country_code": "IN",
                        "monthly_amount_cents": 10000,
                    },
                    headers={ADMIN_CSRF_HEADER: w_csrf},
                )
            ).status_code == 201
            assert (await web_c.get("/api/v1/admin/audit-logs")).status_code == 403
            assert (await web_c.get("/api/v1/admin/users")).status_code == 403
            assert (await web_c.get("/api/v1/admin/overview")).json()["recent_audit"] == []

            # Perf Engineer signs in via PHONE, manages alerts, BLOCKED from billing & users
            r_pl = await perf_c.post(
                "/api/v1/admin/auth/login",
                json={"identifier": "+919998887776", "password": "PerfEng!Password1"},
            )
            assert r_pl.status_code == 200
            p_csrf = r_pl.json()["csrf_token"]
            r_ov_p = await perf_c.get("/api/v1/admin/overview")
            aid = r_ov_p.json()["active_alerts"][0]["alert_id"]
            assert (
                await perf_c.post(
                    f"/api/v1/admin/alerts/{aid}/acknowledge",
                    headers={ADMIN_CSRF_HEADER: p_csrf},
                )
            ).status_code == 200
            assert (
                await perf_c.post(
                    "/api/v1/admin/subscriptions",
                    json={"org_id": "nope", "org_name": "Nope", "monthly_amount_cents": 100},
                    headers={ADMIN_CSRF_HEADER: p_csrf},
                )
            ).status_code == 403
            assert (await perf_c.get("/api/v1/admin/users")).status_code == 403

            # Disabling perf_engineer immediately revokes their active session
            assert (
                await super_c.put(
                    f"/api/v1/admin/users/{perf_uid}",
                    json={"is_active": False},
                    headers={ADMIN_CSRF_HEADER: super_csrf},
                )
            ).status_code == 200
            assert (await perf_c.get("/api/v1/admin/auth/me")).status_code == 401

            # Forgot-password via email OTP revokes super admin's old session
            r_fp = await anon_c.post(
                "/api/v1/admin/auth/forgot-password/request",
                json={"identifier": "boss@company.local"},
            )
            assert r_fp.status_code == 200 and captured_otps[-1][0] == "email"
            email_otp = captured_otps[-1][2]
            r_rst = await anon_c.post(
                "/api/v1/admin/auth/forgot-password/reset",
                json={
                    "identifier": "boss@company.local",
                    "otp": email_otp,
                    "new_password": "NewBoss!Password99",
                },
            )
            assert r_rst.status_code == 200
            assert (await super_c.get("/api/v1/admin/auth/me")).status_code == 401

            # Sign in with new password, then logout cleanly
            r_l2 = await super_c.post(
                "/api/v1/admin/auth/login",
                json={"identifier": "boss@company.local", "password": "NewBoss!Password99"},
            )
            assert r_l2.status_code == 200
            assert (await super_c.post("/api/v1/admin/auth/logout")).status_code == 200
            assert (await super_c.get("/api/v1/admin/auth/me")).status_code in (401, 403)
    finally:
        settings.admin_bootstrap_email = orig_em
        settings.admin_bootstrap_phone = orig_ph
        settings.admin_bootstrap_password = orig_pw
        settings.admin_bootstrap_must_change_password = orig_must
        auth_store._otp_sender = None
        auth_store.reset_all()
        get_alert_engine().reset()
