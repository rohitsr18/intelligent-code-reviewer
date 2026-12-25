import pytest
from fastapi import HTTPException
from httpx import AsyncClient

from app.core.rate_limiter import SimpleRateLimiter


def test_rate_limiter_allows_under_threshold():
    limiter = SimpleRateLimiter(window_seconds=10)
    for _ in range(5):
        remaining = limiter.check_rate_limit(key="user-1", max_requests=10)
        assert remaining >= 0


def test_rate_limiter_blocks_over_threshold():
    limiter = SimpleRateLimiter(window_seconds=10)
    for _ in range(3):
        limiter.check_rate_limit(key="user-2", max_requests=3)

    with pytest.raises(HTTPException) as exc:
        limiter.check_rate_limit(key="user-2", max_requests=3)
    assert exc.value.status_code == 429
    assert "Retry-After" in exc.value.headers


def test_rate_limiter_bounds_memory_with_lru():
    limiter = SimpleRateLimiter(window_seconds=60, max_keys=5)
    for i in range(25):
        limiter.check_rate_limit(key=f"user-{i}", max_requests=10)
    assert len(limiter._history) <= 5


@pytest.mark.asyncio
async def test_secondary_endpoints_enforce_payload_limit_and_validation(async_client: AsyncClient):
    oversized = "a = 1\n" * 6000
    for path, body in (
        ("/api/v1/review/detect-language", {"code": oversized}),
        ("/api/v1/review/scan-sast", {"code": oversized}),
        ("/api/v1/review/audit-dependencies", {"manifest_content": oversized}),
        ("/api/v1/review/audit-tests", {"code": oversized}),
        ("/api/v1/review/sweep-artifacts", {"code": oversized}),
        ("/api/v1/review/detect-contract-drift", {"code": oversized}),
        ("/api/v1/review/lint-architecture", {"code": oversized}),
    ):
        res = await async_client.post(path, json=body)
        assert res.status_code == 413, f"{path} failed to enforce payload limit"

    bad_sev = await async_client.post(
        "/api/v1/review/submit",
        json={"code": "x = 1", "language": "python", "min_severity": "bogus"},
    )
    assert bad_sev.status_code == 422

    # CSV upload size limit (1 MiB default)
    big_csv = (
        b"rule_id,title,language,category,severity,pattern_or_anti_pattern,guidance,tags\n"
        + (b"x" * 1_100_000)
    )
    res_csv = await async_client.post(
        "/api/v1/rules/upload-csv",
        files={"file": ("big.csv", big_csv, "text/csv")},
        headers={"x-mock-user-role": "admin"},
    )
    assert res_csv.status_code == 413
