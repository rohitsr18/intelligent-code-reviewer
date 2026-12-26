"""Tests for real-world customer PR finding outcomes, nightly integration, and trend history."""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.evals.nightly_scores import evaluate_quality_scores, reset_quality_scores_cache
from app.evals.pr_outcomes import PrOutcomeStore, get_pr_outcome_store
from app.main import app
from app.storage.models import ReviewDocument
from app.storage.service import get_storage_service


def test_pr_outcomes_exact_math_idempotency_window_and_pseudonymization(tmp_path):
    store_file = tmp_path / "pr_outcomes.json"
    store = PrOutcomeStore(persist_path=store_file)

    # Empty state -> zero fabricated scores
    empty = store.aggregate()
    assert empty["total_labeled"] == 0
    assert empty["status"] == "collecting_data"
    for cat in empty["categories"]:
        assert cat["precision"] is None
        assert cat["recall"] is None
        assert cat["f1"] is None
        assert cat["status"] == "collecting_data"

    now = datetime(2026, 12, 27, 0, 5, tzinfo=timezone.utc)
    # 2 accepted (TP), 1 dismissed (FP), 1 missed (FN) for security
    store.record_outcome(
        review_id="rev-1",
        category="security",
        outcome="accepted",
        finding_id="f-1",
        actor_email="alice@company.com",
        note="Confirmed SQLi",
        recorded_at=now - timedelta(days=2),
    )
    store.record_outcome(
        review_id="rev-1",
        category="security",
        outcome="dismissed",
        finding_id="f-2",
        actor_email="alice@company.com",
        recorded_at=now - timedelta(days=2),
    )
    # Flip f-2 from dismissed -> accepted: MUST update, NOT double-count!
    _rec, created = store.record_outcome(
        review_id="rev-1",
        category="security",
        outcome="accepted",
        finding_id="f-2",
        actor_email="alice@company.com",
        recorded_at=now - timedelta(days=1),
    )
    assert created is False
    store.record_outcome(
        review_id="rev-2",
        category="security",
        outcome="dismissed",
        finding_id="f-3",
        actor_email="bob@company.com",
        recorded_at=now - timedelta(days=1),
    )
    store.record_outcome(
        review_id="rev-2",
        category="security",
        outcome="missed",
        actor_email="bob@company.com",
        note="Missed SSRF",
        recorded_at=now - timedelta(days=45),  # outside 30-day rolling window
    )

    # Zero raw emails stored on disk (pseudonymized HMAC only)
    raw_disk = store_file.read_text(encoding="utf-8")
    assert "alice@company.com" not in raw_disk
    assert "bob@company.com" not in raw_disk
    assert "pseudo-" in raw_disk

    all_time = store.aggregate(min_samples=3, now_utc=now)
    sec_all = next(c for c in all_time["categories"] if c["category"] == "security")
    # TP=2, FP=1, FN=1 -> Precision=2/3, Recall=2/3, F1=2/3
    assert (sec_all["tp"], sec_all["fp"], sec_all["fn"]) == (2, 1, 1)
    assert sec_all["precision"] == pytest.approx(2 / 3, abs=1e-4)
    assert sec_all["recall"] == pytest.approx(2 / 3, abs=1e-4)
    assert sec_all["f1"] == pytest.approx(2 / 3, abs=1e-4)
    assert sec_all["status"] == "measured"

    # 30-day rolling excludes the 45-day-old missed defect: TP=2, FP=1, FN=0 -> Recall=1.0
    w30 = store.aggregate(window_days=30, min_samples=10, now_utc=now)
    sec_30 = next(c for c in w30["categories"] if c["category"] == "security")
    assert (sec_30["tp"], sec_30["fp"], sec_30["fn"]) == (2, 1, 0)
    assert sec_30["recall"] == 1.0
    assert sec_30["low_confidence"] is True
    assert sec_30["status"] == "low_confidence"

    # Reload from disk into fresh instance -> exact same records persisted
    reloaded = PrOutcomeStore(persist_path=store_file)
    assert reloaded.count() == 4

    # Corrupt file fails safely
    bad = tmp_path / "corrupt.json"
    bad.write_text("{nope", encoding="utf-8")
    assert PrOutcomeStore(persist_path=bad).count() == 0


def test_nightly_evaluator_separates_real_world_and_tracks_history(tmp_path):
    reset_quality_scores_cache()
    scores_file = tmp_path / "quality_scores.json"
    hist_file = tmp_path / "quality_history.json"
    out_store = PrOutcomeStore(persist_path=tmp_path / "outcomes.json")

    day1 = datetime(2026, 12, 26, 18, 35, tzinfo=timezone.utc)  # 2026-12-27 00:05 IST
    out_store.record_outcome(
        review_id="rev-d1",
        category="logging",
        outcome="accepted",
        finding_id="l-1",
        recorded_at=day1,
    )
    snap1 = evaluate_quality_scores(
        persist_path=scores_file,
        history_path=hist_file,
        outcome_store=out_store,
        now_utc=day1,
        tz_name="Asia/Kolkata",
    )
    assert snap1["real_world"]["available"] is True
    assert snap1["real_world"]["total_labeled"] == 1
    assert len(snap1["history"]) == 1

    # Re-running on same day updates that day's history entry instead of duplicating
    out_store.record_outcome(
        review_id="rev-d1", category="logging", outcome="missed", recorded_at=day1
    )
    snap1b = evaluate_quality_scores(
        persist_path=scores_file,
        history_path=hist_file,
        outcome_store=out_store,
        now_utc=day1 + timedelta(hours=1),
        tz_name="Asia/Kolkata",
    )
    assert len(snap1b["history"]) == 1
    assert snap1b["history"][0]["real_world_total_labeled"] == 2

    # Next night appends a second history entry
    day2 = day1 + timedelta(days=1)
    out_store.record_outcome(
        review_id="rev-d2",
        category="testing",
        outcome="dismissed",
        finding_id="t-1",
        recorded_at=day2,
    )
    snap2 = evaluate_quality_scores(
        persist_path=scores_file,
        history_path=hist_file,
        outcome_store=out_store,
        now_utc=day2,
        tz_name="Asia/Kolkata",
    )
    assert len(snap2["history"]) == 2
    saved_hist = json.loads(hist_file.read_text(encoding="utf-8"))
    assert len(saved_hist) == 2
    # Public snapshot must NEVER leak review_id, finding_id, or actor_pseudonym
    raw_snap = json.dumps(snap2)
    assert "rev-d1" not in raw_snap and "actor_pseudonym" not in raw_snap
    reset_quality_scores_cache()


@pytest.mark.asyncio
async def test_finding_outcome_api_ownership_and_public_exposure(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    outcomes = PrOutcomeStore()
    storage = get_storage_service()
    rev_id = "rev-outcome-owner-1"
    await storage.save_review(
        ReviewDocument(
            review_id=rev_id,
            user_id="owner-user-1",
            submitted_by="owner@company.com",
            status="accepted",
            language="python",
            sanitized_code="def f(): return 1\n",
        )
    )
    app.dependency_overrides[get_pr_outcome_store] = lambda: outcomes
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            owner_hdr = {
                "x-mock-user-id": "owner-user-1",
                "x-mock-user-email": "owner@company.com",
                "x-mock-user-role": "engineer",
            }
            other_hdr = {
                "x-mock-user-id": "other-user-2",
                "x-mock-user-email": "other@company.com",
                "x-mock-user-role": "engineer",
            }
            # Non-owner engineer rejected (403)
            assert (
                await c.post(
                    f"/api/v1/reviews/{rev_id}/finding-outcomes",
                    headers=other_hdr,
                    json={"category": "security", "outcome": "accepted"},
                )
            ).status_code == 403

            # Missing review rejected (404)
            assert (
                await c.post(
                    "/api/v1/reviews/rev-missing-999/finding-outcomes",
                    headers=owner_hdr,
                    json={"category": "security", "outcome": "accepted"},
                )
            ).status_code == 404

            # Extra fields rejected (422)
            assert (
                await c.post(
                    f"/api/v1/reviews/{rev_id}/finding-outcomes",
                    headers=owner_hdr,
                    json={"category": "security", "outcome": "accepted", "evil": 1},
                )
            ).status_code == 422

            # Owner records accepted outcome (200)
            ok = await c.post(
                f"/api/v1/reviews/{rev_id}/finding-outcomes",
                headers=owner_hdr,
                json={"category": "security", "outcome": "accepted", "finding_id": "sec-1"},
            )
            assert ok.status_code == 200 and ok.json()["updated"] is False

            # Updating same finding_id sets updated=True (no double count)
            upd = await c.post(
                f"/api/v1/reviews/{rev_id}/finding-outcomes",
                headers=owner_hdr,
                json={"category": "security", "outcome": "dismissed", "finding_id": "sec-1"},
            )
            assert upd.status_code == 200 and upd.json()["updated"] is True
            assert outcomes.count() == 1

            # Public endpoint omits raw review_id and admin outcome endpoint rejects unauth
            pub = (await c.get("/api/v1/public/quality-scores")).json()
            assert rev_id not in json.dumps(pub)
            assert (
                await c.post(
                    "/api/v1/admin/quality-scores/outcomes",
                    json={"review_id": rev_id, "category": "testing", "outcome": "missed"},
                )
            ).status_code in (401, 403)
    finally:
        app.dependency_overrides.clear()
        reset_quality_scores_cache()
