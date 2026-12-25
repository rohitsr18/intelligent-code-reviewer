"""Regression tests for Round 3 Branch 33: Firestore txn order, HMAC pseudonymization, and GDPR integrity."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from httpx import AsyncClient
from pydantic import SecretStr

from app.analytics.client import InMemoryBigQueryBackend, ProductionBigQueryBackend
from app.analytics.models import HistoricalRule, pseudonymize_email
from app.core.config import Settings
from app.storage.firestore import InMemoryFirestoreBackend, ProductionFirestoreBackend
from app.storage.models import ReviewDocument
from app.storage.service import StorageService


def _sample_rev(
    rid: str = "r-1", uid: str = "owner-1", email: str = "owner@co.local"
) -> ReviewDocument:
    return ReviewDocument(
        review_id=rid,
        user_id=uid,
        submitted_by=email,
        submitted_at=datetime.now(timezone.utc),
        status="accepted",
        filename="svc.py",
        language="python",
        original_line_count=10,
        sanitized_code="x = 1",
        secured_prompt="",
        analysis={"overall_score": 85, "summary": "ok", "findings": []},
    )


def test_hmac_pseudonymize_uses_key_and_fails_closed_in_prod():
    with patch("app.analytics.models.get_settings") as mock_gs:
        mock_gs.return_value = Settings(
            ENVIRONMENT="production",
            ANALYTICS_PSEUDONYM_KEY=SecretStr("pepper-a"),
        )
        p1 = pseudonymize_email("alice@co.local")
        mock_gs.return_value = Settings(
            ENVIRONMENT="production",
            ANALYTICS_PSEUDONYM_KEY=SecretStr("pepper-b"),
        )
        p2 = pseudonymize_email("alice@co.local")
        assert p1 != p2 and p1.startswith("pseudo-")

        mock_gs.return_value = Settings(ENVIRONMENT="production", ANALYTICS_PSEUDONYM_KEY=None)
        with pytest.raises(RuntimeError, match="ANALYTICS_PSEUDONYM_KEY"):
            pseudonymize_email("alice@co.local")


@pytest.mark.asyncio
async def test_firestore_txns_strictly_read_before_write_and_preserve_language():
    ops = []
    stores = {"reviews": {}, "users": {}, "sessions": {}}
    backend = ProductionFirestoreBackend()

    class FakeTxn:
        def set(self, ref, data):
            ops.append(("write", ref._coll))
            stores[ref._coll][ref._id] = dict(data)

        def update(self, ref, data):
            ops.append(("write", ref._coll))
            stores[ref._coll][ref._id].update(data)

    def make_ref(coll, doc_id):
        ref = MagicMock()
        ref._coll = coll
        ref._id = doc_id

        def _get(transaction=None):
            if transaction is not None:
                ops.append(("read", coll))
            snap = MagicMock()
            snap.exists = doc_id in stores[coll]
            snap.to_dict.return_value = stores[coll].get(doc_id)
            return snap

        ref.get.side_effect = _get
        ref.set.side_effect = lambda d: stores[coll].__setitem__(doc_id, dict(d))
        ref.update.side_effect = lambda d: stores[coll][doc_id].update(d)
        return ref

    fake_client = MagicMock()
    fake_client.collection.side_effect = lambda name: MagicMock(
        document=lambda doc_id: make_ref(
            "reviews" if "review" in name else "sessions" if "session" in name else "users", doc_id
        )
    )
    fake_client.transaction.return_value = FakeTxn()
    backend._client = fake_client
    backend._initialized = True

    with (
        patch("app.storage.firestore._is_real_firestore_client", return_value=True),
        patch("google.cloud.firestore.transactional", side_effect=lambda fn: fn),
    ):
        await backend.save_review(_sample_rev())
        # Verify zero reads occurred after the first write
        first_write = next(i for i, (k, _) in enumerate(ops) if k == "write")
        assert all(k == "read" for k, _ in ops[:first_write])
        assert all(k == "write" for k, _ in ops[first_write:])

        ops.clear()
        await backend.save_review_feedback("r-1", rating=4, feedback="ok", helpful=True)
        first_write_fb = next(i for i, (k, _) in enumerate(ops) if k == "write")
        assert all(k == "read" for k, _ in ops[:first_write_fb])
        assert all(k == "write" for k, _ in ops[first_write_fb:])

    assert stores["users"]["owner-1"]["score_history"][0]["language"] == "python"


@pytest.mark.asyncio
async def test_cross_user_feedback_erasure_and_revision_summary_truncation():
    mem = InMemoryFirestoreBackend()
    svc = StorageService(backend=mem)
    await svc.save_review(_sample_rev("r-own", "owner-1", "owner@co.local"))
    await svc.add_feedback(
        "r-own", rating=5, feedback="great", helpful=True, author_user_id="rev-99"
    )
    exp = await svc.export_user_data("rev-99")
    assert len(exp["authored_feedback"]) == 1
    deleted = await svc.delete_user_data("rev-99")
    assert deleted["feedback_cleared"] == 1
    assert (await svc.get_review("r-own")).feedback is None

    sess = await svc.create_session("owner-1", "owner@co.local", "T", "python")
    bad_rev = _sample_rev("r-long", "owner-1", "owner@co.local")
    bad_rev.analysis = {"overall_score": 150, "findings": None}
    updated = await svc.add_revision(sess.session_id, bad_rev, summary="s" * 900)
    assert updated is not None
    assert len(updated.revisions[0].summary) == 500
    assert updated.revisions[0].overall_score == 100
    assert updated.revisions[0].findings_count == 0


@pytest.mark.asyncio
async def test_bq_anonymize_deleted_user_pagination_and_privacy_status_codes(
    async_client: AsyncClient,
):
    in_mem = InMemoryBigQueryBackend()
    await in_mem.insert_rules(
        [
            HistoricalRule(
                rule_id="GDPR-1",
                title="T",
                pattern_or_anti_pattern="p",
                guidance="g",
                created_by="lead@co.local",
            )
        ]
    )
    res_anon = await in_mem.anonymize_rule_creator("lead@co.local")
    assert res_anon["rules_anonymized"] == 1
    rules = {r.rule_id: r for r in await in_mem.get_active_rules()}
    assert rules["GDPR-1"].created_by == "deleted-user"

    # Paginated export fetches >500 rows cleanly
    bq = ProductionBigQueryBackend()
    mock_client = MagicMock()
    page1 = [MagicMock(items=lambda i=i: [("review_id", f"r{i}")]) for i in range(500)]
    page2 = [MagicMock(items=lambda: [("review_id", "r500")])]
    jobs = [MagicMock(result=lambda p=p: p) for p in (page1, page2)]
    mock_client.query.side_effect = jobs
    bq._client = mock_client
    bq._initialized = True
    exported = await bq.export_user_events("u-1")
    assert len(exported) == 501

    # DELETE /api/v1/privacy/me returns 202 when BQ streaming buffer defers deletion, 503 on error
    with patch(
        "app.analytics.service.HistoricalLearningService.delete_user_telemetry",
        return_value={
            "telemetry": {"status": "pending_streaming_buffer", "events_deleted": 0},
            "rules": {"status": "noop", "rules_anonymized": 0},
        },
    ):
        r202 = await async_client.delete("/api/v1/privacy/me")
        assert r202.status_code == 202
        assert r202.json()["status"] == "pending_erasure"

    with patch(
        "app.analytics.service.HistoricalLearningService.delete_user_telemetry",
        return_value={
            "telemetry": {"status": "error", "events_deleted": 0},
            "rules": {"status": "noop", "rules_anonymized": 0},
        },
    ):
        r503 = await async_client.delete("/api/v1/privacy/me")
        assert r503.status_code == 503
