"""Tests for Branch 47: integrations, autofix, and tuning-adapters microservices."""

import hashlib
import hmac
import json

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import get_settings
from app.microservices import MicroservicesSettings, ServiceClient, ServiceRegistry
from app.storage.firestore import InMemoryFirestoreBackend
from app.storage.models import ReviewDocument
from app.storage.service import StorageService
from services.autofix.main import create_app as create_autofix_app
from services.integrations.main import create_app as create_integrations_app
from services.storage_privacy.main import create_app as create_storage_app
from services.tuning_adapters.main import create_app as create_tuning_app


@pytest.mark.asyncio
async def test_integrations_autofix_and_tuning_isolated_services(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "none")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    settings = get_settings()
    orig_gh = settings.github_app_enabled
    orig_sec = settings.github_webhook_secret
    orig_auto = settings.auto_pr_enabled
    try:
        settings.github_app_enabled = True
        settings.github_webhook_secret = SecretStr("whsec-ms-test-secret")
        settings.auto_pr_enabled = False

        # 1. Integrations service webhook HMAC verification
        int_app = create_integrations_app()
        body = json.dumps({"action": "labeled", "repository": {"full_name": "org/repo"}}).encode()
        sig = "sha256=" + hmac.new(b"whsec-ms-test-secret", body, hashlib.sha256).hexdigest()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=int_app), base_url="http://integrations.internal"
        ) as c:
            assert (await c.get("/health/live")).json()["service"] == "integrations"
            r_ok = await c.post(
                "/api/v1/integrations/webhooks/github",
                content=body,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "ms-d1",
                    "X-Hub-Signature-256": sig,
                },
            )
            assert r_ok.status_code == 200 and r_ok.json()["status"] == "ignored"

        # 2. Autofix reads remotely from storage-privacy (zero direct Firestore) & degrades to 503 if down
        fs_svc = StorageService(backend=InMemoryFirestoreBackend())
        await fs_svc.save_review(
            ReviewDocument(
                review_id="afx-rev-1",
                user_id="afx-u1",
                submitted_by="afxu1@company.local",
                status="accepted",
                language="python",
                original_line_count=2,
                sanitized_code="x = 1",
                analysis={"overall_score": 80, "summary": "ok", "findings": []},
            )
        )
        storage_app = create_storage_app(storage_service=fs_svc)
        ms_cfg = MicroservicesSettings(INTERNAL_AUTH_MODE="none", MAX_RETRIES_GET=0)
        afx_reg = ServiceRegistry(settings=ms_cfg)
        afx_reg.register(
            ServiceClient(
                "storage-privacy",
                "http://storage.internal",
                transport=httpx.ASGITransport(app=storage_app),
                settings=ms_cfg,
            )
        )
        afx_app = create_autofix_app(registry=afx_reg)
        eng = {"x-mock-user-id": "afx-u1", "x-mock-user-email": "afxu1@company.local"}
        rev = {
            "x-mock-user-id": "afx-r1",
            "x-mock-user-email": "afxr1@company.local",
            "x-mock-user-role": "reviewer",
        }
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=afx_app), base_url="http://autofix.internal"
        ) as c:
            r_plan = await c.post(
                "/api/v1/autofix/plan", json={"review_id": "afx-rev-1"}, headers=eng
            )
            assert r_plan.status_code == 200 and r_plan.json()["auto_merge_allowed"] is False
            r_off = await c.post(
                "/api/v1/autofix/create-pr",
                json={
                    "review_id": "afx-rev-1",
                    "provider": "github",
                    "repo_full_name": "org/repo",
                    "target_number": 1,
                    "base_branch": "main",
                    "base_sha": "a" * 40,
                    "file_contents": {},
                    "dry_run": False,
                },
                headers=rev,
            )
            assert r_off.status_code == 200
            assert "No eligible" in r_off.json()["message"]

            # Storage outage yields clean 503 in autofix without crashing
            def _down(_req):
                raise httpx.ConnectError("down")

            afx_reg.register(
                ServiceClient(
                    "storage-privacy",
                    "http://storage.internal",
                    transport=httpx.MockTransport(_down),
                    settings=ms_cfg,
                )
            )
            assert (
                await c.post("/api/v1/autofix/plan", json={"review_id": "afx-rev-1"}, headers=eng)
            ).status_code == 503

        await afx_reg.aclose_all()

        # 3. Tuning adapters service RBAC enforced
        tun_app = create_tuning_app()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=tun_app), base_url="http://tuning.internal"
        ) as c:
            assert (await c.get("/health/live")).json()["service"] == "tuning-adapters"
            assert (await c.get("/api/v1/adapters", headers=eng)).status_code == 200
            assert (
                await c.post(
                    "/api/v1/adapters/datasets/build",
                    json={"dataset_name": "ds", "ip_rights_attested": True, "examples": []},
                    headers=eng,
                )
            ).status_code == 403
    finally:
        settings.github_app_enabled = orig_gh
        settings.github_webhook_secret = orig_sec
        settings.auto_pr_enabled = orig_auto
        get_microservices_settings.cache_clear()
