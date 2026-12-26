"""Tests for Branch 70: temporary password forced rotation & 45-day admin password expiry."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from pydantic import SecretStr

from app.admin.auth import (
    ADMIN_CSRF_HEADER,
    get_admin_auth_store,
)
from app.core.config import get_settings
from app.core.rate_limiter import rate_limiter
from app.main import app


@pytest.mark.asyncio
async def test_bootstrap_admin_temp_password_forced_change_and_45_day_expiry(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "false")
    rate_limiter.reset()
    auth_store = get_admin_auth_store()
    auth_store.reset_all()

    settings = get_settings()
    orig_em = settings.admin_bootstrap_email
    orig_pw = settings.admin_bootstrap_password
    orig_must = settings.admin_bootstrap_must_change_password
    orig_days = settings.admin_password_max_age_days
    try:
        temp_pw = "TempBoot!Pass2026"
        strong_pw = "NewStrong!Admin99#"
        settings.admin_bootstrap_email = "rohitraj9679@gmail.com"
        settings.admin_bootstrap_password = SecretStr(temp_pw)
        settings.admin_bootstrap_must_change_password = True
        settings.admin_password_max_age_days = 45

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as client:
            # 1) Sign in with temporary password -> flagged must_change_password & 45d expiry
            r_login = await client.post(
                "/api/v1/admin/auth/login",
                json={"identifier": "rohitraj9679@gmail.com", "password": temp_pw},
            )
            assert r_login.status_code == 200
            user = r_login.json()["user"]
            csrf = r_login.json()["csrf_token"]
            assert user["email"] == "rohitraj9679@gmail.com"
            assert user["must_change_password"] is True
            assert user["password_change_required"] is True
            assert user["password_days_remaining"] == 45

            # 2) Operational endpoints MUST fail closed with 403 until password is changed
            assert (await client.get("/api/v1/admin/overview")).status_code == 403
            assert (await client.get("/api/v1/admin/users")).status_code == 403
            assert (await client.get("/api/v1/admin/subscriptions")).status_code == 403

            # 3) /auth/me remains accessible so the UI can show ChangePasswordGate
            r_me = await client.get("/api/v1/admin/auth/me")
            assert r_me.status_code == 200
            assert r_me.json()["user"]["password_change_required"] is True
            assert r_me.json()["password_max_age_days"] == 45

            # 4) Reject weak password (missing symbol) & reusing temporary password
            r_weak = await client.post(
                "/api/v1/admin/auth/change-password",
                json={"current_password": temp_pw, "new_password": "WeakPassword1234"},
                headers={ADMIN_CSRF_HEADER: csrf},
            )
            assert r_weak.status_code == 422

            r_reuse = await client.post(
                "/api/v1/admin/auth/change-password",
                json={"current_password": temp_pw, "new_password": temp_pw},
                headers={ADMIN_CSRF_HEADER: csrf},
            )
            assert r_reuse.status_code == 400

            # 5) Change to strong password -> rotates session & CSRF, unlocks console
            old_cookie = client.cookies.get("cs_admin_session")
            r_chg = await client.post(
                "/api/v1/admin/auth/change-password",
                json={"current_password": temp_pw, "new_password": strong_pw},
                headers={ADMIN_CSRF_HEADER: csrf},
            )
            assert r_chg.status_code == 200
            new_user = r_chg.json()["user"]
            new_csrf = r_chg.json()["csrf_token"]
            assert new_user["must_change_password"] is False
            assert new_user["password_change_required"] is False
            assert new_user["password_days_remaining"] == 45
            assert old_cookie and auth_store.get_session(old_cookie) is None
            assert (await client.get("/api/v1/admin/overview")).status_code == 200

            # 6) Simulate 46 days elapsed -> password expired -> 403 until rotated!
            rec = next(iter(auth_store._users.values()))
            rec.password_changed_at = datetime.now(timezone.utc) - timedelta(days=46)
            assert (await client.get("/api/v1/admin/overview")).status_code == 403
            r_me_exp = await client.get("/api/v1/admin/auth/me")
            assert r_me_exp.json()["user"]["password_expired"] is True
            assert r_me_exp.json()["user"]["password_change_required"] is True
            assert r_me_exp.json()["user"]["password_days_remaining"] == 0

            # 7) Cannot reuse temp_pw from password history on 45-day rotation
            r_hist = await client.post(
                "/api/v1/admin/auth/change-password",
                json={"current_password": strong_pw, "new_password": temp_pw},
                headers={ADMIN_CSRF_HEADER: new_csrf},
            )
            assert r_hist.status_code == 400
            assert "reuse" in r_hist.json()["detail"].lower()

            # 8) Rotate to brand new strong password -> unlocked for another 45 days!
            r_rot = await client.post(
                "/api/v1/admin/auth/change-password",
                json={"current_password": strong_pw, "new_password": "Rotated!Admin2027$"},
                headers={ADMIN_CSRF_HEADER: new_csrf},
            )
            assert r_rot.status_code == 200
            assert r_rot.json()["user"]["password_days_remaining"] == 45
            assert (await client.get("/api/v1/admin/overview")).status_code == 200
    finally:
        settings.admin_bootstrap_email = orig_em
        settings.admin_bootstrap_password = orig_pw
        settings.admin_bootstrap_must_change_password = orig_must
        settings.admin_password_max_age_days = orig_days
        auth_store.reset_all()
        rate_limiter.reset()
