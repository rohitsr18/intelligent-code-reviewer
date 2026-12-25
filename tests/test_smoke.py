"""Smoke Tests — Total blockers on a fresh release build (launch, health, auth, UI, minimal API)."""

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.main import app


@pytest.mark.smoke
def test_smoke_openapi_schema_and_routes_compile():
    schema = app.openapi()
    assert schema["info"]["title"]
    paths = set(schema["paths"].keys())
    for critical in (
        "/health/live",
        "/health/ready",
        "/api/v1/review/submit",
        "/api/v1/reviews",
        "/api/v1/sessions/me",
        "/api/v1/privacy/export",
        "/api/v1/privacy/me",
        "/api/v1/integrations/status",
        "/api/v1/autofix/plan",
        "/api/v1/adapters",
    ):
        assert critical in paths, f"Critical route missing from OpenAPI: {critical}"


@pytest.mark.smoke
def test_smoke_production_config_fails_closed_without_iap():
    insecure = Settings(ENVIRONMENT="production", IAP_ENABLED=False)
    with pytest.raises(RuntimeError, match="IAP_ENABLED"):
        insecure.validate_production_security()


@pytest.mark.smoke
@pytest.mark.asyncio
async def test_smoke_health_ui_assets_and_minimal_review(async_client: AsyncClient):
    assert (await async_client.get("/health")).status_code == 200
    assert (await async_client.get("/health/live")).status_code == 200
    ready = await async_client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"

    assert (await async_client.get("/")).status_code == 200
    assert (await async_client.get("/static/styles.css")).status_code == 200
    assert (await async_client.get("/static/app.js")).status_code == 200

    me = await async_client.get("/api/v1/sessions/me")
    assert me.status_code == 200

    sub = await async_client.post(
        "/api/v1/review/submit",
        json={"code": "def add(a: int, b: int) -> int:\n    return a + b\n", "language": "python"},
    )
    assert sub.status_code == 201
    assert "overall_score" in sub.json()["analysis"]
