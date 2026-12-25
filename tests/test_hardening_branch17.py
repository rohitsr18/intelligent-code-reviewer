"""Targeted tests for Branch 17: BQ views validation, rule deactivation ordering, fail-closed tenant filters, GDPR export/erasure."""

import pytest
from fastapi.testclient import TestClient

from app.analytics.client import InMemoryBigQueryBackend
from app.analytics.models import ReviewAnalyticsEvent, pseudonymize_email
from app.analytics.views import get_rendered_view_sql
from app.main import app
from app.storage.firestore import InMemoryFirestoreBackend


def test_views_sql_validation_and_deactivation_order():
    with pytest.raises(ValueError):
        get_rendered_view_sql("vw_developer_scorecard", "bad`; DROP", "valid_ds")
    with pytest.raises(ValueError):
        get_rendered_view_sql("vw_developer_scorecard", "valid-proj", "bad-hyphen")

    sql = get_rendered_view_sql("vw_recurring_anti_patterns", "my-proj", "code_reviewer_analytics")
    assert sql.index("QUALIFY ROW_NUMBER()") < sql.index("WHERE is_active = TRUE")

    score_sql = get_rendered_view_sql(
        "vw_developer_scorecard", "my-proj", "code_reviewer_analytics"
    )
    assert "user_email" not in score_sql.split("GROUP BY")[-1]


@pytest.mark.asyncio
async def test_fail_closed_empty_user_id_and_email_pseudonymization():
    fs = InMemoryFirestoreBackend()
    bq = InMemoryBigQueryBackend()
    with pytest.raises(ValueError):
        await fs.list_reviews(user_id="")
    with pytest.raises(ValueError):
        await bq.get_analytics_events(user_id="")

    ev = ReviewAnalyticsEvent(
        review_id="r-pseudo",
        user_id="u-1",
        user_email="alice@corp.internal",
        language="python",
        overall_score=88,
    )
    row = ev.to_bigquery_row()
    assert row["user_email"] == pseudonymize_email("alice@corp.internal")
    assert "alice@corp.internal" not in row["user_email"]
    # Idempotent insert
    assert await bq.insert_analytics_event(ev) is True
    assert await bq.insert_analytics_event(ev) is True
    assert len(await bq.export_user_events("u-1")) == 1


def test_gdpr_export_and_delete_include_bigquery_telemetry():
    client = TestClient(app)
    headers = {
        "x-mock-user-id": "gdpr-u1",
        "x-mock-user-email": "gdpr1@corp.local",
        "x-mock-user-role": "engineer",
    }
    sub = client.post(
        "/api/v1/review/submit",
        headers=headers,
        json={
            "code": "def add(a, b):\n    return a + b\n",
            "language": "python",
            "filename": "add.py",
        },
    )
    assert sub.status_code == 201

    exp = client.get("/api/v1/privacy/export", headers=headers)
    assert exp.status_code == 200
    exp_json = exp.json()
    assert len(exp_json["reviews"]) >= 1
    assert "secured_prompt" not in str(exp_json["reviews"])
    assert "telemetry_events" in exp_json and len(exp_json["telemetry_events"]) >= 1

    dele = client.delete("/api/v1/privacy/me", headers=headers)
    assert dele.status_code == 200
    assert dele.json()["bigquery"]["telemetry"]["events_deleted"] >= 1
