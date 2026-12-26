"""End-to-end 9-service mesh tests through the API Gateway & Web BFF."""

import hashlib
import hmac
import json

import httpx
import pytest
from pydantic import SecretStr

from app.analytics.client import InMemoryBigQueryBackend
from app.analytics.service import HistoricalLearningService
from app.core.config import get_settings
from app.microservices import MicroservicesSettings, ServiceClient, ServiceRegistry
from app.reviewer.engine import MockReviewEngine
from app.storage.firestore import InMemoryFirestoreBackend
from app.storage.service import StorageService
from services.admin_portal.main import create_app as create_admin_app
from services.analytics_rules.main import create_app as create_analytics_app
from services.autofix.main import create_app as create_autofix_app
from services.billing_tax.main import create_app as create_billing_app
from services.gateway.main import create_app as create_gateway_app
from services.integrations.main import create_app as create_integrations_app
from services.monitoring_alerts.main import create_app as create_monitoring_app
from services.public_site.main import create_app as create_public_site_app
from services.review_orchestrator.main import create_app as create_orchestrator_app
from services.security_dlp.main import create_app as create_dlp_app
from services.static_analysis.main import create_app as create_static_app
from services.storage_privacy.main import create_app as create_storage_app
from services.tuning_adapters.main import create_app as create_tuning_app


def _build_full_9_service_mesh():
    token = "gateway-mesh-secret-token-123456"
    cfg = MicroservicesSettings(
        INTERNAL_AUTH_MODE="shared_secret",
        INTERNAL_SERVICE_TOKEN=SecretStr(token),
        MAX_RETRIES_GET=0,
    )
    fs_svc = StorageService(backend=InMemoryFirestoreBackend())
    bq_svc = HistoricalLearningService(backend=InMemoryBigQueryBackend())

    dlp_app = create_dlp_app()
    static_app = create_static_app()
    analytics_app = create_analytics_app(learning_service=bq_svc)

    storage_reg = ServiceRegistry(settings=cfg)
    storage_reg.register(
        ServiceClient(
            "analytics-rules",
            "http://analytics.internal",
            transport=httpx.ASGITransport(app=analytics_app),
            settings=cfg,
        )
    )
    storage_app = create_storage_app(registry=storage_reg, storage_service=fs_svc)

    orch_reg = ServiceRegistry(settings=cfg)
    for name, app_obj in (
        ("security-dlp", dlp_app),
        ("static-analysis", static_app),
        ("analytics-rules", analytics_app),
        ("storage-privacy", storage_app),
    ):
        orch_reg.register(
            ServiceClient(
                name,
                f"http://{name}.internal",
                transport=httpx.ASGITransport(app=app_obj),
                settings=cfg,
            )
        )
    orch_app = create_orchestrator_app(registry=orch_reg, review_engine=MockReviewEngine())

    afx_reg = ServiceRegistry(settings=cfg)
    afx_reg.register(
        ServiceClient(
            "storage-privacy",
            "http://storage-privacy.internal",
            transport=httpx.ASGITransport(app=storage_app),
            settings=cfg,
        )
    )
    autofix_app = create_autofix_app(registry=afx_reg)
    integrations_app = create_integrations_app()
    tuning_app = create_tuning_app()
    billing_app = create_billing_app()
    monitoring_app = create_monitoring_app()
    public_site_app = create_public_site_app()
    admin_portal_app = create_admin_app()

    gw_reg = ServiceRegistry(settings=cfg)
    for name, app_obj in (
        ("security-dlp", dlp_app),
        ("static-analysis", static_app),
        ("review-orchestrator", orch_app),
        ("storage-privacy", storage_app),
        ("analytics-rules", analytics_app),
        ("integrations", integrations_app),
        ("autofix", autofix_app),
        ("tuning-adapters", tuning_app),
        ("billing-tax", billing_app),
        ("monitoring-alerts", monitoring_app),
        ("public-site", public_site_app),
        ("admin-portal", admin_portal_app),
    ):
        gw_reg.register(
            ServiceClient(
                name,
                f"http://{name}.internal",
                transport=httpx.ASGITransport(app=app_obj),
                settings=cfg,
            )
        )
    gw_app = create_gateway_app(registry=gw_reg)
    return cfg, gw_reg, gw_app


@pytest.mark.asyncio
async def test_full_9_service_mesh_through_gateway_and_isolation(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "gateway-mesh-secret-token-123456")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    settings = get_settings()
    orig_gh = settings.github_app_enabled
    orig_sec = settings.github_webhook_secret
    try:
        settings.github_app_enabled = True
        settings.github_webhook_secret = SecretStr("whsec-gw-mesh")
        cfg, gw_reg, gw_app = _build_full_9_service_mesh()
        eng = {"x-mock-user-id": "gw-u1", "x-mock-user-email": "gwu1@company.local"}
        rev = {
            "x-mock-user-id": "gw-r1",
            "x-mock-user-email": "gwr1@company.local",
            "x-mock-user-role": "reviewer",
        }
        fake_gh = "ghp_" + "1234567890abcdef" * 2 + "1234"

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gw_app), base_url="http://gateway.local"
        ) as c:
            # UI & aggregated health
            assert (await c.get("/")).status_code == 200
            r_hlth = await c.get("/api/v1/gateway/services-health")
            assert r_hlth.status_code == 200 and r_hlth.json()["status"] == "ready"
            assert all(v == "alive" for v in r_hlth.json()["services"].values())

            # Identity resolved directly at gateway (zero storage dependency)
            assert (await c.get("/api/v1/sessions/me", headers=eng)).json()[
                "email"
            ] == "gwu1@company.local"

            # Full review flows gateway -> orchestrator -> DLP + static + analytics + storage
            r_sub = await c.post(
                "/api/v1/review/submit",
                json={
                    "code": f'tok = "{fake_gh}"\ndef f(x): return eval(x)\n',
                    "language": "python",
                },
                headers=eng,
            )
            assert r_sub.status_code == 201
            rid = r_sub.json()["review_id"]
            assert fake_gh not in r_sub.text

            # Read back review via gateway -> storage-privacy
            assert (await c.get(f"/api/v1/review/{rid}", headers=eng)).status_code == 200

            # Standalone analyzer via gateway -> static-analysis
            r_sast = await c.post(
                "/api/v1/review/scan-sast",
                json={"code": "import pickle\npickle.loads(b'x')\n", "language": "python"},
                headers=eng,
            )
            assert r_sast.status_code == 200 and r_sast.json()["critical_count"] >= 1

            # Multipart CSV upload via gateway -> analytics-rules
            csv_bytes = (
                b"rule_id,title,language,category,severity,pattern_or_anti_pattern,guidance,tags\n"
                b"GW-01,No Eval,python,security,high,eval(,Avoid eval,sec\n"
            )
            r_csv = await c.post(
                "/api/v1/rules/upload-csv",
                files={"file": ("rules.csv", csv_bytes, "text/csv")},
                headers=rev,
            )
            assert r_csv.status_code == 201 and r_csv.json()["imported_count"] == 1

            # Autofix plan via gateway -> autofix -> storage-privacy
            assert (
                await c.post("/api/v1/autofix/plan", json={"review_id": rid}, headers=eng)
            ).status_code == 200

            # Webhook passthrough without IAP JWT via gateway -> integrations
            wh_body = json.dumps(
                {"action": "labeled", "repository": {"full_name": "org/repo"}}
            ).encode()
            wh_sig = "sha256=" + hmac.new(b"whsec-gw-mesh", wh_body, hashlib.sha256).hexdigest()
            r_wh = await c.post(
                "/api/v1/integrations/webhooks/github",
                content=wh_body,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "gw-d1",
                    "X-Hub-Signature-256": wh_sig,
                },
            )
            assert r_wh.status_code == 200

            # Spoofed external X-Actor-* headers are ignored; gateway uses verified user (eng)
            r_spoof = await c.get(
                "/api/v1/adapters",
                headers={**eng, "X-Actor-Role": "admin", "X-Actor-User-Id": "evil-admin"},
            )
            assert r_spoof.status_code == 200
            r_spoof_write = await c.post(
                "/api/v1/adapters/datasets/build",
                json={"dataset_name": "ds", "ip_rights_attested": True, "examples": []},
                headers={**eng, "X-Actor-Role": "admin", "X-Actor-User-Id": "evil-admin"},
            )
            assert r_spoof_write.status_code == 403

            # Kill integrations & tuning-adapters -> gateway UI, review, storage, rules remain 100% healthy!
            def _dead(_req):
                raise httpx.ConnectError("service crashed")

            for dead_name in ("integrations", "tuning-adapters"):
                gw_reg.register(
                    ServiceClient(
                        dead_name,
                        f"http://{dead_name}.internal",
                        transport=httpx.MockTransport(_dead),
                        settings=cfg,
                    )
                )
            assert (await c.get("/api/v1/integrations/status", headers=eng)).status_code == 503
            assert (await c.get("/api/v1/adapters", headers=eng)).status_code == 503
            assert (await c.get("/")).status_code == 200
            assert (await c.get(f"/api/v1/review/{rid}", headers=eng)).status_code == 200
            assert (await c.get("/api/v1/rules", headers=eng)).status_code == 200
            r_deg = await c.get("/api/v1/gateway/services-health")
            assert r_deg.json()["status"] == "degraded"
            assert r_deg.json()["services"]["integrations"] == "unavailable"
            assert r_deg.json()["services"]["storage-privacy"] == "alive"

        await gw_reg.aclose_all()
    finally:
        settings.github_app_enabled = orig_gh
        settings.github_webhook_secret = orig_sec
        get_microservices_settings.cache_clear()
