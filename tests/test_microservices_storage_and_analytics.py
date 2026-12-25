"""Tests for Branch 45: storage-privacy and analytics-rules isolated microservices."""

import httpx
import pytest

from app.analytics.client import InMemoryBigQueryBackend
from app.analytics.service import HistoricalLearningService
from app.microservices import (
    INTERNAL_TOKEN_HEADER,
    MicroservicesSettings,
    ServiceClient,
    ServiceRegistry,
)
from app.storage.firestore import InMemoryFirestoreBackend
from app.storage.service import StorageService
from services.analytics_rules.main import create_app as create_analytics_app
from services.storage_privacy.main import create_app as create_storage_app


@pytest.mark.asyncio
async def test_storage_and_analytics_cross_service_gdpr_and_isolation(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "mesh-secret-token-value-123456")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    try:
        fs_svc = StorageService(backend=InMemoryFirestoreBackend())
        bq_backend = InMemoryBigQueryBackend()
        bq_svc = HistoricalLearningService(backend=bq_backend)

        analytics_app = create_analytics_app(learning_service=bq_svc)
        ms_cfg = MicroservicesSettings(
            INTERNAL_AUTH_MODE="shared_secret",
            INTERNAL_SERVICE_TOKEN="mesh-secret-token-value-123456",
        )
        reg = ServiceRegistry(settings=ms_cfg)
        reg.register(
            ServiceClient(
                "analytics-rules",
                "http://analytics.internal",
                transport=httpx.ASGITransport(app=analytics_app),
                settings=ms_cfg,
            )
        )
        storage_app = create_storage_app(registry=reg, storage_service=fs_svc)

        tok = {INTERNAL_TOKEN_HEADER: "mesh-secret-token-value-123456"}
        actor = {
            **tok,
            "X-Actor-User-Id": "ms-u1",
            "X-Actor-Email": "msu1@company.local",
            "X-Actor-Role": "engineer",
        }

        async with (
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=analytics_app),
                base_url="http://analytics.internal",
            ) as ac,
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=storage_app), base_url="http://storage.internal"
            ) as sc,
        ):
            # Unauthenticated internal call rejected
            assert (
                await ac.post("/internal/v1/analytics/erase", json={"user_id": "x"})
            ).status_code == 401

            # Save review internally and read back through storage service
            r_save = await sc.post(
                "/internal/v1/storage/reviews",
                json={
                    "review_id": "ms-rev-1",
                    "user_id": "ms-u1",
                    "submitted_by": "msu1@company.local",
                    "status": "accepted",
                    "language": "python",
                    "original_line_count": 3,
                    "sanitized_code": "x = 1",
                },
                headers=tok,
            )
            assert r_save.status_code == 201
            r_get = await sc.get("/api/v1/review/ms-rev-1", headers=actor)
            assert r_get.status_code == 200 and r_get.json()["review_id"] == "ms-rev-1"

            # Record telemetry event in analytics-rules
            r_ev = await ac.post(
                "/internal/v1/analytics/events",
                json={
                    "review_id": "ms-rev-1",
                    "user_id": "ms-u1",
                    "user_email": "msu1@company.local",
                    "language": "python",
                    "original_line_count": 3,
                    "overall_score": 90,
                    "model_used": "mock",
                    "evaluation_latency_ms": 100,
                    "review_status": "accepted",
                },
                headers=tok,
            )
            assert r_ev.status_code == 200 and r_ev.json()["recorded"] is True

            # Export merges Firestore + Analytics microservice events
            r_exp = await sc.get("/api/v1/privacy/export", headers=actor)
            assert r_exp.status_code == 200
            exp = r_exp.json()
            assert exp["telemetry_export_status"] == "ok"
            assert len(exp["telemetry_events"]) == 1

            # Streaming-buffer deferral propagates honest 202 pending_erasure
            async def _pending(_uid):
                return {"status": "pending_streaming_buffer", "rows_affected": 0}

            bq_backend.delete_user_events = _pending
            r_202 = await sc.delete("/api/v1/privacy/me", headers=actor)
            assert r_202.status_code == 202 and r_202.json()["status"] == "pending_erasure"

            # When analytics-rules goes down completely, storage returns honest 503 partial_failure
            def _down(_req):
                raise httpx.ConnectError("analytics offline")

            reg.register(
                ServiceClient(
                    "analytics-rules",
                    "http://analytics.internal",
                    transport=httpx.MockTransport(_down),
                    settings=ms_cfg,
                )
            )
            r_503 = await sc.delete("/api/v1/privacy/me", headers=actor)
            assert r_503.status_code == 503

        await reg.aclose_all()
    finally:
        get_microservices_settings.cache_clear()
