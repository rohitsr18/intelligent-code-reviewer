"""Tests for Branch 46: review-orchestrator fault isolation across 4 downstream services."""

import httpx
import pytest

from app.analytics.client import InMemoryBigQueryBackend
from app.analytics.service import HistoricalLearningService
from app.microservices import MicroservicesSettings, ServiceClient, ServiceRegistry
from app.reviewer.engine import MockReviewEngine
from app.storage.firestore import InMemoryFirestoreBackend
from app.storage.service import StorageService
from services.analytics_rules.main import create_app as create_analytics_app
from services.review_orchestrator.main import create_app as create_orchestrator_app
from services.security_dlp.main import create_app as create_dlp_app
from services.static_analysis.main import create_app as create_static_app
from services.storage_privacy.main import create_app as create_storage_app


def _make_mesh():
    cfg = MicroservicesSettings(INTERNAL_AUTH_MODE="none", MAX_RETRIES_GET=0)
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
    orch_reg.register(
        ServiceClient(
            "security-dlp",
            "http://dlp.internal",
            transport=httpx.ASGITransport(app=dlp_app),
            settings=cfg,
        )
    )
    orch_reg.register(
        ServiceClient(
            "static-analysis",
            "http://static.internal",
            transport=httpx.ASGITransport(app=static_app),
            settings=cfg,
        )
    )
    orch_reg.register(
        ServiceClient(
            "analytics-rules",
            "http://analytics.internal",
            transport=httpx.ASGITransport(app=analytics_app),
            settings=cfg,
        )
    )
    orch_reg.register(
        ServiceClient(
            "storage-privacy",
            "http://storage.internal",
            transport=httpx.ASGITransport(app=storage_app),
            settings=cfg,
        )
    )
    orch_app = create_orchestrator_app(registry=orch_reg, review_engine=MockReviewEngine())
    return cfg, orch_reg, orch_app


@pytest.mark.asyncio
async def test_orchestrator_happy_path_and_each_downstream_failure(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "none")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    try:
        cfg, reg, orch_app = _make_mesh()
        actor = {"x-mock-user-id": "o-u1", "x-mock-user-email": "ou1@company.local"}
        fake_gh = "ghp_" + "1234567890abcdef" * 2 + "1234"

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=orch_app), base_url="http://orch.internal"
        ) as c:
            # Happy path: all 5 services cooperate
            r_ok = await c.post(
                "/api/v1/review/submit",
                json={
                    "code": f'tok = "{fake_gh}"\ndef f(x): return eval(x)\n',
                    "language": "python",
                },
                headers=actor,
            )
            assert r_ok.status_code == 201
            assert r_ok.headers["x-review-persisted"] == "true"
            assert r_ok.json()["redactions_count"] >= 1
            assert fake_gh not in r_ok.text

            def _offline(_req):
                raise httpx.ConnectError("down")

            # Analytics down -> review STILL 201 persisted!
            reg.register(
                ServiceClient(
                    "analytics-rules",
                    "http://analytics.internal",
                    transport=httpx.MockTransport(_offline),
                    settings=cfg,
                )
            )
            r_no_bq = await c.post(
                "/api/v1/review/submit",
                json={"code": "def add(a: int, b: int) -> int:\n    return a + b\n"},
                headers=actor,
            )
            assert r_no_bq.status_code == 201
            assert "analytics-rules" in r_no_bq.headers.get("x-degraded-services", "")

            # Static-analysis down -> review STILL 201 with SYS-ANALYZER-ERR-001!
            reg.register(
                ServiceClient(
                    "static-analysis",
                    "http://static.internal",
                    transport=httpx.MockTransport(_offline),
                    settings=cfg,
                )
            )
            r_no_sa = await c.post(
                "/api/v1/review/submit",
                json={"code": "def add(a: int, b: int) -> int:\n    return a + b\n"},
                headers=actor,
            )
            assert r_no_sa.status_code == 201
            assert "static-analysis" in r_no_sa.headers.get("x-degraded-services", "")

            # Storage down -> review STILL 201 with X-Review-Persisted: false!
            reg.register(
                ServiceClient(
                    "storage-privacy",
                    "http://storage.internal",
                    transport=httpx.MockTransport(_offline),
                    settings=cfg,
                )
            )
            r_no_fs = await c.post(
                "/api/v1/review/submit",
                json={"code": "def add(a: int, b: int) -> int:\n    return a + b\n"},
                headers=actor,
            )
            assert r_no_fs.status_code == 201
            assert r_no_fs.headers["x-review-persisted"] == "false"

            # DLP down -> FAIL CLOSED HTTP 503 (never send unredacted code to LLM!)
            reg.register(
                ServiceClient(
                    "security-dlp",
                    "http://dlp.internal",
                    transport=httpx.MockTransport(_offline),
                    settings=cfg,
                )
            )
            r_no_dlp = await c.post(
                "/api/v1/review/submit",
                json={"code": f'secret = "{fake_gh}"\n'},
                headers=actor,
            )
            assert r_no_dlp.status_code == 503
            assert fake_gh not in r_no_dlp.text

        await reg.aclose_all()
    finally:
        get_microservices_settings.cache_clear()
