import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_liveness_probe(async_client: AsyncClient):
    for path in ("/health", "/health/live"):
        res = await async_client.get(path)
        assert res.status_code == 200
        assert res.json() == {"status": "alive"}


@pytest.mark.asyncio
async def test_readiness_probe_minimal_disclosure(async_client: AsyncClient):
    res = await async_client.get("/health/ready")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ready"
    assert "version" in data
    # Must NOT leak internal auth/security posture publicly
    assert "environment" not in data
    assert "features" not in data
    assert "iap_enabled" not in data


@pytest.mark.asyncio
async def test_security_headers_and_request_id_present(async_client: AsyncClient):
    res = await async_client.get("/health/live", headers={"X-Request-ID": "trace-abc-123"})
    assert res.headers.get("x-request-id") == "trace-abc-123"
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("x-xss-protection") == "0"
    assert "max-age=" in res.headers.get("strict-transport-security", "")
    assert res.headers.get("referrer-policy") == "no-referrer"
    assert "default-src 'self'" in res.headers.get("content-security-policy", "")
    assert "object-src 'none'" in res.headers.get("content-security-policy", "")
    assert res.headers.get("permissions-policy") is not None
    assert res.headers.get("cross-origin-opener-policy") == "same-origin"
    assert res.headers.get("cross-origin-resource-policy") == "same-origin"


@pytest.mark.asyncio
async def test_invalid_request_id_regenerated(async_client: AsyncClient):
    res = await async_client.get("/health/live", headers={"X-Request-ID": "bad\nheader!$$"})
    assert res.headers.get("x-request-id") != "bad\nheader!$$"
    assert len(res.headers.get("x-request-id", "")) > 8


@pytest.mark.asyncio
async def test_no_wildcard_credentialed_cors(async_client: AsyncClient):
    res = await async_client.options(
        "/api/v1/review/submit",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert res.headers.get("access-control-allow-origin") != "https://evil.example"
    assert not (
        res.headers.get("access-control-allow-origin") == "*"
        and res.headers.get("access-control-allow-credentials") == "true"
    )
