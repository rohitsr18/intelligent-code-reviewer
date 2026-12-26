"""Tests for nightly live F1 and Recall scoring across Security, Logging, and Testing."""

from datetime import datetime, timezone

import httpx
import pytest

from app.evals.nightly_scores import (
    compute_next_nightly_run,
    evaluate_quality_scores,
    get_latest_quality_scores,
    reset_quality_scores_cache,
)
from app.main import app


def test_compute_next_nightly_run_after_midnight_ist():
    # 2026-12-26 23:30 IST = 2026-12-26 18:00 UTC -> next 00:05 IST is 2026-12-26 18:35 UTC
    now_before = datetime(2026, 12, 26, 18, 0, tzinfo=timezone.utc)
    nxt = compute_next_nightly_run(now_before, "Asia/Kolkata")
    assert nxt == datetime(2026, 12, 26, 18, 35, tzinfo=timezone.utc)

    # 2026-12-27 00:10 IST = 2026-12-26 18:40 UTC -> next 00:05 IST is 2026-12-27 18:35 UTC
    now_after = datetime(2026, 12, 26, 18, 40, tzinfo=timezone.utc)
    nxt2 = compute_next_nightly_run(now_after, "Asia/Kolkata")
    assert nxt2 == datetime(2026, 12, 27, 18, 35, tzinfo=timezone.utc)


def test_live_evaluation_runs_real_analyzers_and_persists_atomically(tmp_path):
    reset_quality_scores_cache()
    out_file = tmp_path / "quality_scores.json"
    fixed_ts = datetime(2026, 12, 26, 18, 35, 0, tzinfo=timezone.utc)

    snap = evaluate_quality_scores(
        persist_path=out_file,
        now_utc=fixed_ts,
        tz_name="Asia/Kolkata",
    )
    assert out_file.exists()
    assert snap["available"] is True
    assert snap["data_source"] == "live_analyzer_benchmark"
    assert snap["calculated_at"] == fixed_ts.isoformat()
    assert "IST" in snap["calculated_at_local"]
    assert snap["next_run_at"] == "2026-12-27T18:35:00+00:00"
    assert snap["duration_ms"] >= 0.0

    by_cat = {c["category"]: c for c in snap["categories"]}
    assert set(by_cat.keys()) == {"security", "logging", "testing", "architecture"}
    assert snap["pipeline_coverage"]["deterministic_engines_evaluated"] == 12
    assert snap["pipeline_coverage"]["llm_engine_included"] is False
    for name, c in by_cat.items():
        assert c["engines"], name
        # Verify exact mathematical consistency of live TP/FP/TN/FN -> Recall & F1
        assert c["samples_evaluated"] == c["tp"] + c["fp"] + c["tn"] + c["fn"]
        expected_recall = c["tp"] / (c["tp"] + c["fn"])
        expected_f1 = (2 * c["tp"]) / (2 * c["tp"] + c["fp"] + c["fn"])
        assert c["recall"] == pytest.approx(expected_recall, abs=1e-4), name
        assert c["f1"] == pytest.approx(expected_f1, abs=1e-4), name
        assert c["f1_pct"] == pytest.approx(round(expected_f1 * 100.0, 2), abs=1e-2), name

    # Reload from disk after cache reset -> returns exact persisted snapshot & timestamp
    reset_quality_scores_cache()
    loaded = get_latest_quality_scores(persist_path=out_file, auto_compute_if_missing=False)
    assert loaded["calculated_at"] == fixed_ts.isoformat()
    assert loaded["categories"] == snap["categories"]
    reset_quality_scores_cache()


def test_missing_scores_returns_honest_unavailable_when_auto_compute_disabled(tmp_path):
    reset_quality_scores_cache()
    missing = tmp_path / "does_not_exist.json"
    res = get_latest_quality_scores(persist_path=missing, auto_compute_if_missing=False)
    assert res["available"] is False
    assert res["categories"] == []
    assert res["calculated_at"] is None


@pytest.mark.asyncio
async def test_public_quality_scores_endpoint_and_admin_auth(monkeypatch):
    reset_quality_scores_cache()
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        r = await c.get("/api/v1/public/quality-scores")
        assert r.status_code == 200
        assert r.headers.get("cache-control") == "no-store"
        body = r.json()
        assert body["available"] is True
        assert body["calculated_at"] is not None
        assert {x["category"] for x in body["categories"]} == {
            "security",
            "logging",
            "testing",
            "architecture",
        }
        # Unauthenticated manual recalculation must be rejected
        assert (await c.post("/api/v1/admin/quality-scores/recalculate")).status_code in (401, 403)
    reset_quality_scores_cache()
