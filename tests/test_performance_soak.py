"""Performance & Soak Tests — Cold start, latency budgets, concurrency, and bounded RAM/leak checks."""

import asyncio
import gc
import subprocess
import sys
import time
import tracemalloc

import pytest
from httpx import AsyncClient

from app.core.rate_limiter import SimpleRateLimiter
from app.integrations.security import DeliveryReplayGuard
from app.reviewer.engine import ReviewDeterministicCache
from app.reviewer.models import ReviewAnalysisResult


@pytest.mark.perf
def test_perf_cold_start_import_under_budget():
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    elapsed = time.perf_counter() - t0
    assert proc.returncode == 0, proc.stderr
    assert elapsed < 6.0, f"Cold start import took {elapsed:.2f}s (budget: 6.0s)"


@pytest.mark.perf
@pytest.mark.asyncio
async def test_perf_review_latency_budget_and_concurrency(async_client: AsyncClient):
    payload = {"code": "def add(a: int, b: int) -> int:\n    return a + b\n", "language": "python"}
    # Warm-up
    assert (await async_client.post("/api/v1/review/submit", json=payload)).status_code == 201

    latencies_ms = []
    for _ in range(10):
        t0 = time.perf_counter()
        res = await async_client.post("/api/v1/review/submit", json=payload)
        assert res.status_code == 201
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p95 = latencies_ms[int(len(latencies_ms) * 0.9) - 1]
    assert p95 < 500.0, f"Local p95 review latency {p95:.1f}ms exceeded 500ms budget"

    # Concurrent burst (15 parallel requests)
    t0 = time.perf_counter()
    burst = await asyncio.gather(
        *[async_client.post("/api/v1/review/submit", json=payload) for _ in range(15)]
    )
    burst_ms = (time.perf_counter() - t0) * 1000.0
    assert all(r.status_code == 201 for r in burst)
    assert burst_ms < 2000.0, f"15-request burst took {burst_ms:.1f}ms (budget: 2000ms)"


@pytest.mark.perf
def test_soak_bounded_caches_and_memory_stability():
    limiter = SimpleRateLimiter(window_seconds=60, max_keys=128)
    cache = ReviewDeterministicCache(capacity=128)
    replay = DeliveryReplayGuard(max_entries=128, ttl_seconds=60)
    sample_res = ReviewAnalysisResult(overall_score=90, summary="ok", verdict="APPROVE")

    gc.collect()
    tracemalloc.start()
    try:
        # Warm-up pass
        for i in range(500):
            limiter.check_rate_limit(f"warm-{i}", max_requests=100)
            cache.put(f"warm-{i}", sample_res)
            replay.mark_if_new(f"warm-{i}")
        gc.collect()
        baseline_bytes, _ = tracemalloc.get_traced_memory()

        # Sustained soak pass (10x cardinality)
        for i in range(5000):
            limiter.check_rate_limit(f"soak-{i}", max_requests=100)
            cache.put(f"soak-{i}", sample_res)
            replay.mark_if_new(f"soak-{i}")
        gc.collect()
        after_bytes, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(limiter._history) <= 128
    assert len(cache) <= 128
    assert len(replay._seen) <= 128
    # Memory growth after warm-up must stay tightly bounded (< 1 MiB)
    growth_bytes = after_bytes - baseline_bytes
    assert growth_bytes < 1_048_576, f"Potential memory leak detected: +{growth_bytes} bytes"
