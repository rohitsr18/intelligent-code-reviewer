"""Branch 50 chaos & fault-isolation tests across the 9-service architecture."""

import asyncio
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app.microservices import MicroservicesSettings, ServiceClient, ServiceRegistry
from services.gateway.main import create_app as create_gateway_app
from services.static_analysis.main import create_app as create_static_app
from services.storage_privacy.main import create_app as create_storage_app

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_circuit_breaker_short_circuits_dead_service_while_peers_stay_healthy(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "chaos-secret-token-value-123456")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    try:
        cfg = MicroservicesSettings(
            INTERNAL_AUTH_MODE="shared_secret",
            INTERNAL_SERVICE_TOKEN=SecretStr("chaos-secret-token-value-123456"),
            CB_FAILURE_THRESHOLD=2,
            CB_RECOVERY_TIMEOUT_SECONDS=60.0,
            MAX_RETRIES_GET=0,
        )
        dead_calls = [0]

        def _always_503(_req: httpx.Request) -> httpx.Response:
            dead_calls[0] += 1
            return httpx.Response(503, json={"detail": "bq overloaded"})

        reg = ServiceRegistry(settings=cfg)
        reg.register(
            ServiceClient(
                "analytics-rules",
                "http://analytics-rules.internal",
                transport=httpx.MockTransport(_always_503),
                settings=cfg,
            )
        )
        reg.register(
            ServiceClient(
                "static-analysis",
                "http://static-analysis.internal",
                transport=httpx.ASGITransport(app=create_static_app()),
                settings=cfg,
            )
        )
        reg.register(
            ServiceClient(
                "storage-privacy",
                "http://storage-privacy.internal",
                transport=httpx.ASGITransport(app=create_storage_app()),
                settings=cfg,
            )
        )
        gw_app = create_gateway_app(registry=reg)
        eng = {"x-mock-user-id": "ch-u1", "x-mock-user-email": "chu1@company.local"}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gw_app), base_url="http://gateway.local"
        ) as c:
            # First two failures trip the analytics-rules circuit breaker
            assert (await c.get("/api/v1/rules", headers=eng)).status_code == 503
            assert (await c.get("/api/v1/rules", headers=eng)).status_code == 503
            assert dead_calls[0] == 2

            # Third call short-circuits immediately (Retry-After set; dead service NOT called!)
            r_open = await c.get("/api/v1/rules", headers=eng)
            assert r_open.status_code == 503
            assert "retry-after" in r_open.headers
            assert dead_calls[0] == 2

            # Peers remain completely healthy & fast
            r_sast = await c.post(
                "/api/v1/review/scan-sast",
                json={"code": "import pickle\npickle.loads(b'x')\n", "language": "python"},
                headers={**eng, "X-Request-ID": "trace-chaos-1"},
            )
            assert r_sast.status_code == 200
            assert r_sast.headers["x-request-id"] == "trace-chaos-1"
            assert (await c.get("/")).status_code == 200

        await reg.aclose_all()
    finally:
        get_microservices_settings.cache_clear()


@pytest.mark.asyncio
async def test_hanging_service_times_out_504_without_blocking_concurrent_gateway_calls(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "none")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    try:
        cfg = MicroservicesSettings(INTERNAL_AUTH_MODE="none", MAX_RETRIES_GET=0)

        async def _hang(_req: httpx.Request) -> httpx.Response:
            await asyncio.sleep(1.0)
            return httpx.Response(200, json={})

        reg = ServiceRegistry(settings=cfg)
        reg.register(
            ServiceClient(
                "tuning-adapters",
                "http://tuning-adapters.internal",
                timeout_seconds=0.05,
                transport=httpx.MockTransport(_hang),
                settings=cfg,
            )
        )
        gw_app = create_gateway_app(registry=reg)
        eng = {"x-mock-user-id": "ch-u2", "x-mock-user-email": "chu2@company.local"}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gw_app), base_url="http://gateway.local"
        ) as c:
            r_hang, r_live = await asyncio.gather(
                c.get("/api/v1/adapters", headers=eng),
                c.get("/health/live"),
            )
            assert r_hang.status_code == 504
            assert r_live.status_code == 200
        await reg.aclose_all()
    finally:
        get_microservices_settings.cache_clear()


def test_microservices_architecture_doc_lists_all_9_services():
    doc = (REPO_ROOT / "docs" / "MICROSERVICES_ARCHITECTURE.md").read_text(encoding="utf-8")
    for svc in (
        "gateway",
        "security-dlp",
        "static-analysis",
        "review-orchestrator",
        "storage-privacy",
        "analytics-rules",
        "integrations",
        "autofix",
        "tuning-adapters",
    ):
        assert svc in doc


@pytest.mark.asyncio
async def test_internal_oidc_auth_header_paths_and_factory_error_handlers(monkeypatch):
    from unittest.mock import patch

    from fastapi import APIRouter, Depends
    from pydantic import BaseModel

    from app.microservices import (
        ACTOR_EMAIL_HEADER,
        ACTOR_ROLE_HEADER,
        ACTOR_USER_ID_HEADER,
        INTERNAL_TOKEN_HEADER,
        build_internal_auth_headers,
        create_service_app,
        require_internal_or_iap_user,
    )
    from app.microservices.auth import _OIDC_TOKEN_CACHE
    from app.microservices.config import get_microservices_settings

    _OIDC_TOKEN_CACHE.clear()
    cfg_oidc = MicroservicesSettings(
        INTERNAL_AUTH_MODE="oidc",
        INTERNAL_OIDC_AUDIENCE="https://target.internal",
    )
    with patch("google.oauth2.id_token.fetch_id_token", return_value="fake-oidc-jwt") as mock_fetch:
        h1 = build_internal_auth_headers("https://target.internal", settings=cfg_oidc)
        h2 = build_internal_auth_headers("https://target.internal", settings=cfg_oidc)
        assert h1 == {"Authorization": "Bearer fake-oidc-jwt"}
        assert h2 == h1
        assert mock_fetch.call_count == 1  # Cached

    cfg_none = MicroservicesSettings(INTERNAL_AUTH_MODE="none")
    assert build_internal_auth_headers("http://svc.internal", settings=cfg_none) == {}

    monkeypatch.setenv("INTERNAL_AUTH_MODE", "oidc")
    monkeypatch.setenv("INTERNAL_OIDC_AUDIENCE", "https://demo.internal")
    get_microservices_settings.cache_clear()
    try:

        class _Payload(BaseModel):
            count: int

        r = APIRouter()

        @r.post("/validate")
        async def _val(p: _Payload):
            return {"count": p.count}

        @r.get("/crash")
        async def _crash():
            raise RuntimeError("sensitive internal detail")

        @r.get("/whoami")
        async def _whoami(user=Depends(require_internal_or_iap_user)):
            return {"user_id": user.user_id, "role": user.role.value}

        app_obj = create_service_app(
            "cov-svc",
            title="Coverage Test Service",
            routers=[(r, "")],
            readiness_hook=lambda: {"custom_check": "ok"},
            enable_production_security_validation=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_obj, raise_app_exceptions=False),
            base_url="https://demo.internal",
        ) as c:
            hlth = await c.get("/health/ready")
            assert hlth.status_code == 200 and hlth.json()["custom_check"] == "ok"

            # 422 strips echoed input value
            r422 = await c.post("/validate", json={"count": "SECRET_INPUT_VALUE"})
            assert r422.status_code == 422 and "SECRET_INPUT_VALUE" not in r422.text
            assert r422.json()["service"] == "cov-svc"

            # 500 masks internal exception detail
            r500 = await c.get("/crash")
            assert r500.status_code == 500 and "sensitive internal detail" not in r500.text

            # Untrusted actor headers rejected in oidc mode
            assert (
                await c.get(
                    "/whoami",
                    headers={
                        ACTOR_USER_ID_HEADER: "u1",
                        ACTOR_EMAIL_HEADER: "u1@x.com",
                        ACTOR_ROLE_HEADER: "admin",
                    },
                )
            ).status_code == 401

            # Invalid Bearer token rejected
            with patch(
                "google.oauth2.id_token.verify_oauth2_token", side_effect=ValueError("bad sig")
            ):
                assert (
                    await c.get(
                        "/whoami",
                        headers={
                            "Authorization": "Bearer bad-tok",
                            ACTOR_USER_ID_HEADER: "u1",
                            ACTOR_EMAIL_HEADER: "u1@x.com",
                            ACTOR_ROLE_HEADER: "admin",
                        },
                    )
                ).status_code == 401

            # Valid OIDC Bearer token + valid actor headers accepted
            with patch("google.oauth2.id_token.verify_oauth2_token", return_value={"sub": "sa-gw"}):
                r_ok = await c.get(
                    "/whoami",
                    headers={
                        "Authorization": "Bearer good-tok",
                        ACTOR_USER_ID_HEADER: "u1",
                        ACTOR_EMAIL_HEADER: "u1@x.com",
                        ACTOR_ROLE_HEADER: "reviewer",
                    },
                )
                assert r_ok.status_code == 200 and r_ok.json()["role"] == "reviewer"

                # Malformed actor role rejected 401 even when caller auth succeeds
                assert (
                    await c.get(
                        "/whoami",
                        headers={
                            "Authorization": "Bearer good-tok",
                            ACTOR_USER_ID_HEADER: "u1",
                            ACTOR_EMAIL_HEADER: "u1@x.com",
                            ACTOR_ROLE_HEADER: "root",
                        },
                    )
                ).status_code == 401

        monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
        monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "cov-secret-token-value-123456")
        get_microservices_settings.cache_clear()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_obj), base_url="https://demo.internal"
        ) as c:
            assert (
                await c.get(
                    "/whoami",
                    headers={
                        INTERNAL_TOKEN_HEADER: "wrong-token",
                        ACTOR_USER_ID_HEADER: "u1",
                        ACTOR_EMAIL_HEADER: "u1@x.com",
                    },
                )
            ).status_code == 401
    finally:
        _OIDC_TOKEN_CACHE.clear()
        get_microservices_settings.cache_clear()
