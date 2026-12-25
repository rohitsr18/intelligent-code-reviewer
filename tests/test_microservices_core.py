"""Unit tests for Branch 43 shared microservices resilience, auth, client, and factory."""

import asyncio

import httpx
import pytest
from fastapi import APIRouter, Depends, HTTPException
from pydantic import SecretStr

from app.auth.models import AuthenticatedUser, Role
from app.microservices import (
    ACTOR_EMAIL_HEADER,
    ACTOR_ROLE_HEADER,
    ACTOR_USER_ID_HEADER,
    INTERNAL_TOKEN_HEADER,
    REQUEST_ID_HEADER,
    BreakerState,
    CircuitBreaker,
    CircuitOpenError,
    MicroservicesSettings,
    ServiceBusyError,
    ServiceClient,
    ServiceRegistry,
    ServiceTimeoutError,
    actor_from_headers,
    create_service_app,
    headers_from_actor,
    verify_internal_request,
)


def test_circuit_breaker_closed_open_half_open_recovery():
    now = [100.0]
    br = CircuitBreaker(
        "analytics-rules",
        failure_threshold=2,
        recovery_timeout_seconds=10.0,
        half_open_max_calls=2,
        clock=lambda: now[0],
    )
    assert br.state == BreakerState.CLOSED
    assert br.allow_request() is True
    br.record_failure()
    assert br.state == BreakerState.CLOSED
    br.record_failure()
    assert br.state == BreakerState.OPEN
    assert br.allow_request() is False
    assert br.retry_after_seconds() == pytest.approx(10.0, abs=0.1)

    now[0] += 11.0
    assert br.state == BreakerState.HALF_OPEN
    assert br.allow_request() is True
    assert br.allow_request() is True
    assert br.allow_request() is False  # Bounded probe capacity

    br.record_success()
    br.record_success()
    assert br.state == BreakerState.CLOSED
    assert br.snapshot()["short_circuits"] == 2


def test_circuit_breaker_half_open_failure_reopens():
    now = [0.0]
    br = CircuitBreaker(
        "dlp",
        failure_threshold=1,
        recovery_timeout_seconds=5.0,
        half_open_max_calls=1,
        clock=lambda: now[0],
    )
    br.record_failure()
    assert br.state == BreakerState.OPEN
    now[0] += 6.0
    assert br.allow_request() is True
    br.record_failure()
    assert br.state == BreakerState.OPEN


def test_microservices_settings_fail_closed_in_production(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        cfg_none = MicroservicesSettings(INTERNAL_AUTH_MODE="none")
        with pytest.raises(ValueError, match="INTERNAL_AUTH_MODE=none"):
            cfg_none.validate_internal_security()

        cfg_short = MicroservicesSettings(
            INTERNAL_AUTH_MODE="shared_secret",
            INTERNAL_SERVICE_TOKEN=SecretStr("short"),
        )
        with pytest.raises(ValueError, match="16 characters"):
            cfg_short.validate_internal_security()

        cfg_http = MicroservicesSettings(
            INTERNAL_AUTH_MODE="shared_secret",
            INTERNAL_SERVICE_TOKEN=SecretStr("a" * 32),
            SECURITY_DLP_URL="http://internal-dlp.example.com",
        )
        with pytest.raises(ValueError, match="https://"):
            cfg_http.validate_internal_security()
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_service_client_4xx_does_not_trip_breaker_and_5xx_does():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path, dict(request.headers)))
        if request.url.path == "/bad":
            return httpx.Response(422, json={"detail": "bad input"})
        if request.url.path == "/boom":
            return httpx.Response(503, json={"detail": "overloaded"})
        return httpx.Response(200, json={"ok": True})

    cfg = MicroservicesSettings(
        INTERNAL_AUTH_MODE="shared_secret",
        INTERNAL_SERVICE_TOKEN=SecretStr("secret-token-value-123456"),
        CB_FAILURE_THRESHOLD=2,
        MAX_RETRIES_GET=1,
    )
    client = ServiceClient(
        "static-analysis",
        "http://static.internal",
        transport=httpx.MockTransport(handler),
        settings=cfg,
    )
    actor = AuthenticatedUser(user_id="u1", email="u1@example.com", role=Role.REVIEWER)

    try:
        r422 = await client.post_json("/bad", {"x": 1}, actor=actor, request_id="req-42")
        assert r422.status_code == 422
        assert client.circuit_breaker.state == BreakerState.CLOSED
        sent_headers = calls[0][2]
        assert sent_headers[INTERNAL_TOKEN_HEADER.lower()] == "secret-token-value-123456"
        assert sent_headers[ACTOR_USER_ID_HEADER.lower()] == "u1"
        assert sent_headers[ACTOR_EMAIL_HEADER.lower()] == "u1@example.com"
        assert sent_headers[ACTOR_ROLE_HEADER.lower()] == "reviewer"
        assert sent_headers[REQUEST_ID_HEADER.lower()] == "req-42"

        # GET retries once on 503, POST does not
        r_get_503 = await client.get_json("/boom")
        assert r_get_503.status_code == 503
        assert len([c for c in calls if c[1] == "/boom"]) == 2

        r_post_503 = await client.post_json("/boom", {})
        assert r_post_503.status_code == 503
        assert client.circuit_breaker.state == BreakerState.OPEN

        with pytest.raises(CircuitOpenError):
            await client.get_json("/ok")
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_service_client_timeout_and_bulkhead_isolation():
    async def slow_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.25)
        return httpx.Response(200, json={"ok": True})

    cfg = MicroservicesSettings(INTERNAL_AUTH_MODE="none")
    client = ServiceClient(
        "slow-svc",
        "http://slow.internal",
        timeout_seconds=0.05,
        max_concurrent=1,
        bulkhead_wait_timeout_seconds=0.05,
        max_retries_get=0,
        transport=httpx.MockTransport(slow_handler),
        settings=cfg,
    )
    try:
        with pytest.raises(ServiceTimeoutError):
            await client.get_json("/hang")

        # Saturate bulkhead explicitly to verify fast rejection
        await client._semaphore.acquire()
        try:
            with pytest.raises(ServiceBusyError):
                await client.post_json("/busy", {})
        finally:
            client._semaphore.release()
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_service_factory_internal_auth_health_and_safe_errors(monkeypatch):
    monkeypatch.setenv("INTERNAL_AUTH_MODE", "shared_secret")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "test-internal-token-1234567890")
    from app.microservices.config import get_microservices_settings

    get_microservices_settings.cache_clear()
    try:
        router = APIRouter()

        @router.post("/internal/echo", dependencies=[Depends(verify_internal_request)])
        async def _echo(payload: dict):
            return {"echo": payload}

        @router.get("/boom")
        async def _boom():
            raise HTTPException(status_code=400, detail="bad")

        reg = ServiceRegistry()
        svc_app = create_service_app(
            "demo-service",
            title="Demo Microservice",
            routers=[(router, "")],
            registry=reg,
            enable_production_security_validation=False,
        )
        transport = httpx.ASGITransport(app=svc_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://demo.internal") as c:
            live = await c.get("/health/live")
            assert live.status_code == 200 and live.json()["service"] == "demo-service"
            assert live.headers["x-service-name"] == "demo-service"
            assert "content-security-policy" in live.headers

            unauth = await c.post("/internal/echo", json={"a": 1})
            assert unauth.status_code == 401

            auth = await c.post(
                "/internal/echo",
                json={"a": 1},
                headers={INTERNAL_TOKEN_HEADER: "test-internal-token-1234567890"},
            )
            assert auth.status_code == 200 and auth.json() == {"echo": {"a": 1}}

            bad = await c.get("/boom")
            assert bad.status_code == 400 and bad.json()["service"] == "demo-service"
    finally:
        get_microservices_settings.cache_clear()


def test_actor_header_roundtrip_and_invalid_role_rejected():
    user = AuthenticatedUser(
        user_id="u-1", email="u1@org.com", role=Role.ADMIN, hosted_domain="org.com"
    )
    hdrs = headers_from_actor(user)

    class _FakeReq:
        def __init__(self, headers):
            self.headers = headers

    parsed = actor_from_headers(_FakeReq(hdrs))
    assert parsed is not None
    assert parsed.user_id == "u-1"
    assert parsed.role == Role.ADMIN
    assert parsed.hosted_domain == "org.com"

    bad_hdrs = {**hdrs, ACTOR_ROLE_HEADER: "superadmin"}
    assert actor_from_headers(_FakeReq(bad_hdrs)) is None
