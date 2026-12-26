"""Tests for live nightly F1 and Recall scoring backed ONLY by real customer PR outcomes."""

from datetime import datetime, timezone

import httpx
import pytest

from app.evals.nightly_scores import (
    compute_next_nightly_run,
    evaluate_quality_scores,
    get_latest_quality_scores,
    reset_quality_scores_cache,
)
from app.evals.pr_outcomes import PrOutcomeStore
from app.main import app


def test_compute_next_nightly_run_after_midnight_ist():
    now_before = datetime(2026, 12, 26, 18, 0, tzinfo=timezone.utc)
    assert compute_next_nightly_run(now_before, "Asia/Kolkata") == datetime(
        2026, 12, 26, 18, 35, tzinfo=timezone.utc
    )
    now_after = datetime(2026, 12, 26, 18, 40, tzinfo=timezone.utc)
    assert compute_next_nightly_run(now_after, "Asia/Kolkata") == datetime(
        2026, 12, 27, 18, 35, tzinfo=timezone.utc
    )


def test_empty_outcomes_produce_zero_fake_or_hardcoded_scores(tmp_path):
    reset_quality_scores_cache()
    out_file = tmp_path / "quality_scores.json"
    hist_file = tmp_path / "quality_scores_history.json"
    empty_store = PrOutcomeStore(persist_path=tmp_path / "pr_outcomes.json")
    fixed_ts = datetime(2026, 12, 26, 18, 35, 0, tzinfo=timezone.utc)

    snap = evaluate_quality_scores(
        persist_path=out_file,
        history_path=hist_file,
        outcome_store=empty_store,
        now_utc=fixed_ts,
        tz_name="Asia/Kolkata",
    )
    assert out_file.exists()
    assert snap["available"] is False
    assert snap["status"] == "collecting_data"
    assert snap["data_source"] == "live_customer_pr_outcomes"
    assert snap["total_labeled"] == 0
    assert snap["calculated_at"] == fixed_ts.isoformat()
    assert "IST" in snap["calculated_at_local"]
    assert snap["next_run_at"] == "2026-12-27T18:35:00+00:00"
    for cat in snap["categories"]:
        assert cat["precision"] is None
        assert cat["recall"] is None
        assert cat["f1"] is None
        assert cat["status"] == "collecting_data"

    # Reload from disk after cache reset -> preserves exact snapshot & timestamp
    reset_quality_scores_cache()
    loaded = get_latest_quality_scores(persist_path=out_file, auto_compute_if_missing=False)
    assert loaded["calculated_at"] == fixed_ts.isoformat()
    assert loaded["available"] is False
    reset_quality_scores_cache()


def test_real_outcomes_drive_exact_nightly_f1_and_recall(tmp_path):
    reset_quality_scores_cache()
    out_file = tmp_path / "quality_scores.json"
    hist_file = tmp_path / "quality_scores_history.json"
    pr_store = PrOutcomeStore(persist_path=tmp_path / "pr_outcomes.json")
    fixed_ts = datetime(2026, 12, 26, 18, 35, 0, tzinfo=timezone.utc)

    # Security: 3 accepted (TP), 1 dismissed (FP), 1 missed (FN) -> P=0.75, R=0.75, F1=0.75
    for idx in range(3):
        pr_store.record_outcome(
            review_id=f"rev-{idx}",
            category="security",
            outcome="accepted",
            finding_id=f"f-{idx}",
            recorded_at=fixed_ts,
        )
    pr_store.record_outcome(
        review_id="rev-fp",
        category="security",
        outcome="dismissed",
        finding_id="f-fp",
        recorded_at=fixed_ts,
    )
    pr_store.record_outcome(
        review_id="rev-fn",
        category="security",
        outcome="missed",
        recorded_at=fixed_ts,
    )

    snap = evaluate_quality_scores(
        persist_path=out_file,
        history_path=hist_file,
        outcome_store=pr_store,
        now_utc=fixed_ts,
        tz_name="Asia/Kolkata",
    )
    assert snap["available"] is True
    assert snap["total_labeled"] == 5
    by_cat = {c["category"]: c for c in snap["categories"]}
    assert set(by_cat.keys()) == {"security", "logging", "testing"}
    sec = by_cat["security"]
    assert (sec["tp"], sec["fp"], sec["fn"]) == (3, 1, 1)
    assert sec["precision"] == 0.75 and sec["recall"] == 0.75 and sec["f1"] == 0.75
    # Untouched categories stay honestly null (never fake/hardcoded!)
    assert by_cat["logging"]["f1"] is None and by_cat["logging"]["recall"] is None
    assert by_cat["testing"]["f1"] is None and by_cat["testing"]["recall"] is None
    reset_quality_scores_cache()


def test_missing_scores_returns_honest_unavailable_when_auto_compute_disabled(tmp_path):
    reset_quality_scores_cache()
    res = get_latest_quality_scores(
        persist_path=tmp_path / "missing.json", auto_compute_if_missing=False
    )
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
        assert body["data_source"] == "live_customer_pr_outcomes"
        assert body["calculated_at"] is not None
        assert {x["category"] for x in body["categories"]} == {
            "security",
            "logging",
            "testing",
        }
        assert (await c.post("/api/v1/admin/quality-scores/recalculate")).status_code in (401, 403)
    reset_quality_scores_cache()
