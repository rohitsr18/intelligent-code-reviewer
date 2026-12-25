"""Unit tests for ProductionFirestoreBackend and ProductionBigQueryBackend using mocked GCP clients."""

import sys
import types
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.analytics.client import (
    InMemoryBigQueryBackend,
    ProductionBigQueryBackend,
    _validate_bq_identifier,
)
from app.analytics.models import (
    HistoricalRule,
    ReviewAnalyticsEvent,
    RuleCategory,
    RuleSeverity,
)
from app.storage.firestore import (
    InMemoryFirestoreBackend,
    ProductionFirestoreBackend,
    _apply_feedback_to_profile,
)
from app.storage.models import (
    DeveloperGrowthProfile,
    ReviewDocument,
    ReviewSessionDocument,
    SessionRevisionItem,
)


def _sample_review(review_id: str = "rev-1", user_id: str = "u-1") -> ReviewDocument:
    return ReviewDocument(
        review_id=review_id,
        user_id=user_id,
        submitted_by="u1@company.com",
        language="python",
        filename="app.py",
        sanitized_code="x = 1",
        status="completed",
        analysis={
            "overall_score": 88,
            "verdict": "APPROVE",
            "findings": [{"category": "security", "severity": "low"}],
            "growth_tips": [{"topic": "Type Safety"}],
        },
        submitted_at=datetime.now(timezone.utc),
    )


def _sample_session(session_id: str = "sess-1", user_id: str = "u-1") -> ReviewSessionDocument:
    return ReviewSessionDocument(
        session_id=session_id,
        user_id=user_id,
        email="u1@company.com",
        title="Refactor",
        language="python",
    )


def _make_doc_snap(exists: bool, data=None, ref=None):
    snap = MagicMock()
    snap.exists = exists
    snap.to_dict.return_value = data
    snap.reference = ref or MagicMock()
    return snap


# ---------------------------------------------------------------------------
# Firestore Production Backend Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_production_firestore_full_crud_with_mocked_client():
    backend = ProductionFirestoreBackend()
    stores = {"reviews": {}, "users": {}, "sessions": {}}

    def make_doc_ref(coll_name, doc_id):
        ref = MagicMock()
        ref.set.side_effect = lambda d: stores[coll_name].__setitem__(doc_id, dict(d))
        ref.update.side_effect = lambda d: stores[coll_name][doc_id].update(d)
        ref.delete.side_effect = lambda: stores[coll_name].pop(doc_id, None)
        ref.get.side_effect = lambda: _make_doc_snap(
            doc_id in stores[coll_name],
            stores[coll_name].get(doc_id),
            ref=ref,
        )
        return ref

    def make_query(coll_name, filters=None):
        filters = list(filters or [])
        q = MagicMock()
        q.where.side_effect = lambda k, op, v: make_query(coll_name, filters + [(k, v)])
        q.order_by.return_value = q
        q.offset.return_value = q
        q.limit.return_value = q

        def _filtered():
            items = []
            for doc_id, data in stores[coll_name].items():
                if all(data.get(k) == v for k, v in filters):
                    items.append(_make_doc_snap(True, data, ref=make_doc_ref(coll_name, doc_id)))
            return items

        q.stream.side_effect = _filtered
        agg_val = MagicMock()
        agg_val.value = len(_filtered())
        q.count.return_value.get.return_value = [[agg_val]]
        return q

    def collection(name):
        # map configured collection names to buckets
        bucket = "reviews" if "review" in name else "sessions" if "session" in name else "users"
        c = MagicMock()
        c.document.side_effect = lambda doc_id: make_doc_ref(bucket, doc_id)
        c.where.side_effect = lambda k, op, v: make_query(bucket, [(k, v)])
        c.order_by.return_value = make_query(bucket)
        return c

    mock_client = MagicMock()
    mock_client.collection.side_effect = collection
    backend._client = mock_client
    backend._initialized = True

    review = _sample_review()
    assert await backend.save_review(review) is True

    fetched = await backend.get_review("rev-1")
    assert fetched is not None and fetched.review_id == "rev-1"
    assert await backend.get_review("missing") is None

    items, total = await backend.list_reviews(user_id="u-1", language="python", status="completed")
    assert total == 1 and len(items) == 1

    # Save initial feedback and re-submit to verify idempotent average update
    fb1 = await backend.save_review_feedback("rev-1", rating=4, feedback="good", helpful=True)
    assert fb1 is not None and fb1.feedback.rating == 4
    fb2 = await backend.save_review_feedback("rev-1", rating=2, feedback="changed", helpful=False)
    assert fb2 is not None and fb2.feedback.rating == 2
    assert await backend.save_review_feedback("missing", 5, "x", True) is None

    profile = await backend.get_growth_profile("u-1")
    assert profile is not None
    assert profile.total_feedback_given == 1
    assert profile.average_feedback_rating == 2.0

    # Sessions
    sess = _sample_session()
    await backend.create_session(sess)
    assert (await backend.get_session("sess-1")) is not None
    rev_item = SessionRevisionItem(
        revision_index=1,
        review_id="rev-1",
        filename="app.py",
        overall_score=91,
        findings_count=0,
        summary="Clean refactor",
    )
    updated = await backend.add_session_revision("sess-1", rev_item)
    assert updated is not None and len(updated.revisions) == 1
    assert await backend.add_session_revision("missing", rev_item) is None

    # GDPR export & delete
    exported = await backend.export_user_data("u-1")
    assert len(exported["reviews"]) == 1
    assert len(exported["sessions"]) == 1
    assert exported["profile"] is not None

    deleted = await backend.delete_user_data("u-1")
    assert deleted == {
        "reviews_deleted": 1,
        "sessions_deleted": 1,
        "profiles_deleted": 1,
        "feedback_cleared": 0,
    }
    assert await backend.get_review("rev-1") is None


@pytest.mark.asyncio
async def test_production_firestore_fails_closed_when_unavailable_in_prod(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        backend = ProductionFirestoreBackend()
        backend._client = None
        backend._initialized = True
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.save_review(_sample_review())
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.get_review("rev-1")
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.list_reviews()
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.save_review_feedback("rev-1", 5, "ok", True)
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.get_growth_profile("u-1")
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.create_session(_sample_session())
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.get_session("sess-1")
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.export_user_data("u-1")
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.delete_user_data("u-1")
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_production_firestore_falls_back_in_dev_and_evicts_bounded_emulator():
    mem = InMemoryFirestoreBackend(max_items=2)
    for i in range(3):
        await mem.save_review(_sample_review(review_id=f"r-{i}", user_id=f"u-{i}"))
    assert await mem.get_review("r-0") is None
    assert await mem.get_review("r-2") is not None
    mem.reset()
    assert await mem.get_review("r-2") is None

    # Idempotent feedback math helper
    prof = DeveloperGrowthProfile(user_id="u-x", email="x@y.com", total_feedback_given=0)
    _apply_feedback_to_profile(prof, new_rating=4)
    _apply_feedback_to_profile(prof, new_rating=2)
    assert prof.average_feedback_rating == 3.0
    _apply_feedback_to_profile(prof, new_rating=4, previous_rating=2)
    assert prof.average_feedback_rating == 4.0


# ---------------------------------------------------------------------------
# BigQuery Production Backend Tests
# ---------------------------------------------------------------------------


def test_validate_bq_identifier_rejects_sql_injection():
    assert _validate_bq_identifier("my_dataset_1", "dataset") == "my_dataset_1"
    for bad in ("", "a.b", "my_dataset-1", "ds\n", "ds; DROP TABLE x", "ds`"):
        with pytest.raises(ValueError):
            _validate_bq_identifier(bad, "dataset")


@pytest.mark.asyncio
async def test_production_bigquery_crud_and_schema_creation_with_mocked_client():
    fake_bq = types.ModuleType("google.cloud.bigquery")
    fake_bq.DatasetReference = lambda proj, ds: (proj, ds)
    fake_bq.Dataset = lambda ref: MagicMock(ref=ref)
    fake_bq.Table = lambda table_id, schema=None: MagicMock(table_id=table_id, schema=schema)
    fake_bq.TimePartitioningType = types.SimpleNamespace(DAY="DAY")
    fake_bq.TimePartitioning = lambda **kwargs: kwargs
    fake_bq.ScalarQueryParameter = lambda name, typ, val: (name, typ, val)
    fake_bq.QueryJobConfig = lambda query_parameters=None: types.SimpleNamespace(
        query_parameters=query_parameters or []
    )
    fake_bq.SchemaField = MagicMock()

    mock_client = MagicMock()
    mock_client.get_dataset.side_effect = RuntimeError("not found")
    mock_client.get_table.side_effect = RuntimeError("not found")
    mock_client.insert_rows_json.return_value = []

    row_obj = types.SimpleNamespace(
        rule_id="R-100",
        title="No bare except",
        language="python",
        category="bugs",  # legacy alias normalized to "bug"
        severity="high",
        pattern_or_anti_pattern="except:",
        guidance="Catch specific exceptions",
        tags=["reliability"],
        is_active=True,
        created_at=datetime.now(timezone.utc),
        created_by="admin@company.com",
    )
    mock_job = MagicMock()
    mock_job.result.return_value = [row_obj]
    mock_client.query.return_value = mock_job

    with patch.dict(sys.modules, {"google.cloud.bigquery": fake_bq}):
        backend = ProductionBigQueryBackend()
        backend._client = mock_client
        backend._initialized = True
        backend._ensure_dataset_and_tables()
        assert mock_client.create_dataset.called
        assert mock_client.create_table.call_count == 2

        rule = HistoricalRule(
            rule_id="R-100",
            title="No bare except",
            language="python",
            category=RuleCategory.BUG,
            severity=RuleSeverity.HIGH,
            pattern_or_anti_pattern="except:",
            guidance="Catch specific exceptions",
        )
        assert await backend.insert_rules([rule]) == 1

        rules = await backend.get_active_rules(language="python")
        assert len(rules) == 1
        assert rules[0].category == RuleCategory.BUG
        called_sql = mock_client.query.call_args[0][0]
        assert "QUALIFY ROW_NUMBER()" in called_sql

        ev = ReviewAnalyticsEvent(
            review_id="rev-1",
            user_id="u-1",
            user_email="u1@company.com",
            language="python",
            overall_score=90,
            verdict="APPROVE",
            matched_rule_ids=["R-100"],
        )
        assert await backend.insert_analytics_event(ev) is True

        # Return row-like mapping for analytics query
        row_map = MagicMock()
        row_map.items.return_value = [("review_id", "rev-1"), ("overall_score", 90)]
        mock_job.result.return_value = [row_map]
        events = await backend.get_analytics_events(user_id="u-1", limit=10)
        assert events == [{"review_id": "rev-1", "overall_score": 90}]
        limit_sql = mock_client.query.call_args[0][0]
        assert "LIMIT @limit" in limit_sql


@pytest.mark.asyncio
async def test_production_bigquery_fails_closed_in_prod(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        backend = ProductionBigQueryBackend()
        backend._client = None
        backend._initialized = True
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.insert_rules([])
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.get_active_rules()
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.insert_analytics_event(
                ReviewAnalyticsEvent(
                    review_id="r",
                    user_id="u",
                    user_email="u@x",
                    language="python",
                    overall_score=80,
                    verdict="COMMENT",
                )
            )
        with pytest.raises(RuntimeError, match="unavailable in production"):
            await backend.get_analytics_events()
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_in_memory_bigquery_bounds_events():
    mem = InMemoryBigQueryBackend(seed=True, max_events=2)
    for i in range(4):
        await mem.insert_analytics_event(
            ReviewAnalyticsEvent(
                review_id=f"r-{i}",
                user_id="u-1",
                user_email="u@x",
                language="python",
                overall_score=80,
                verdict="COMMENT",
            )
        )
    events = await mem.get_analytics_events(limit=10)
    assert len(events) == 2
