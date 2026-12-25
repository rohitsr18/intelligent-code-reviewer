"""Integration / E2E Tests — Complete multi-step workflows and permission handoffs across modules."""

import pytest
from httpx import AsyncClient

from app.storage.service import get_storage_service

_SYNTH_AWS = "AKIA" + "IOSFODNN7EXAMPLE"


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_e2e_full_developer_lifecycle_submit_to_gdpr_erasure(async_client: AsyncClient):
    alice = {"x-mock-user-email": "alice-e2e@company.com", "x-mock-user-id": "u-alice-e2e"}
    bob = {"x-mock-user-email": "bob-e2e@company.com", "x-mock-user-id": "u-bob-e2e"}
    reviewer = {
        "x-mock-user-role": "reviewer",
        "x-mock-user-email": "rev-e2e@company.com",
        "x-mock-user-id": "u-rev-e2e",
    }

    # 1. Alice submits code containing a secret & unsafe eval
    sub = await async_client.post(
        "/api/v1/review/submit",
        json={
            "code": f'KEY = "{_SYNTH_AWS}"\ndef run(x):\n    return eval(x)\n',
            "language": "python",
            "filename": "handler.py",
            "context": "Add request parser",
        },
        headers=alice,
    )
    assert sub.status_code == 201
    rid = sub.json()["review_id"]
    assert _SYNTH_AWS not in sub.text
    assert sub.json()["redactions_count"] >= 1

    # 2. Bob cannot read Alice's review; Reviewer can
    assert (await async_client.get(f"/api/v1/review/{rid}", headers=bob)).status_code == 403
    assert (await async_client.get(f"/api/v1/review/{rid}", headers=reviewer)).status_code == 200

    # 3. Alice submits feedback -> reflected in detail and growth profile
    fb = await async_client.post(
        f"/api/v1/reviews/{rid}/feedback",
        json={"rating": 4, "feedback": "Helpful catch", "helpful": True},
        headers=alice,
    )
    assert fb.status_code == 200

    hist = await async_client.get(
        "/api/v1/reviews?language=python&limit=20&offset=0", headers=alice
    )
    assert hist.status_code == 200
    assert any(item["review_id"] == rid for item in hist.json()["items"])

    growth = await async_client.get("/api/v1/growth/me", headers=alice)
    assert growth.status_code == 200
    assert growth.json()["total_reviews"] >= 1
    assert growth.json()["total_feedback_given"] >= 1

    # 4. Multi-round session create & revise (including reviewer handoff ownership check)
    sess = await async_client.post(
        "/api/v1/sessions",
        json={"title": "Fix eval parser", "language": "python"},
        headers=alice,
    )
    assert sess.status_code == 201
    sid = sess.json()["session_id"]

    rev1 = await async_client.post(
        f"/api/v1/sessions/{sid}/revise",
        json={
            "code": "import ast\ndef run(x):\n    return ast.literal_eval(x)\n",
            "filename": "handler.py",
        },
        headers=reviewer,
    )
    assert rev1.status_code == 200
    rev_id = rev1.json()["revisions"][0]["review_id"]
    # Alice can replay reviewer's revision in her own session
    assert (await async_client.get(f"/api/v1/review/{rev_id}", headers=alice)).status_code == 200

    # 5. Auto-PR plan handoff (dry-run; verifies no raw secrets leak in plan)
    plan = await async_client.post(
        "/api/v1/autofix/plan",
        json={"review_id": rid},
        headers=alice,
    )
    assert plan.status_code == 200
    assert _SYNTH_AWS not in plan.text
    assert plan.json()["auto_merge_allowed"] is False

    # 6. GDPR export includes review, session, profile, and telemetry_events
    exp = await async_client.get("/api/v1/privacy/export", headers=alice)
    assert exp.status_code == 200
    assert _SYNTH_AWS not in exp.text
    assert "telemetry_events" in exp.json()

    # 7. GDPR erase removes Alice's data cleanly -> subsequent reads return 404
    deleted = await async_client.delete("/api/v1/privacy/me", headers=alice)
    assert deleted.status_code == 200
    assert deleted.json()["reviews_deleted"] >= 1
    assert (await async_client.get(f"/api/v1/review/{rid}", headers=alice)).status_code == 404
    assert await get_storage_service().get_session(sid) is None


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_e2e_rules_csv_enrichment_and_masking_handoff(async_client: AsyncClient):
    reviewer = {"x-mock-user-role": "reviewer", "x-mock-user-email": "lead-e2e@company.com"}
    engineer = {"x-mock-user-role": "engineer", "x-mock-user-email": "eng-e2e@company.com"}

    csv_bytes = (
        b"rule_id,title,language,category,severity,pattern_or_anti_pattern,guidance,tags\n"
        b"E2E-SEC-01,Ban Pickle,python,security,critical,pickle.loads,Use json.loads,security;e2e\n"
    )
    up = await async_client.post(
        "/api/v1/rules/upload-csv",
        files={"file": ("e2e_rules.csv", csv_bytes, "text/csv")},
        headers=reviewer,
    )
    assert up.status_code == 201

    # Engineer sees rule with masked creator email
    rules_eng = await async_client.get("/api/v1/rules?language=python", headers=engineer)
    assert rules_eng.status_code == 200
    e2e_rule = [r for r in rules_eng.json() if r["rule_id"] == "E2E-SEC-01"]
    assert e2e_rule and "@" not in e2e_rule[0]["created_by"]

    # Review submission automatically picks up active rules
    sub = await async_client.post(
        "/api/v1/review/submit",
        json={"code": "import pickle\ndef load(b): return pickle.loads(b)\n", "language": "python"},
        headers=engineer,
    )
    assert sub.status_code == 201
    assert sub.json()["rules_applied_count"] >= 1
    assert sub.json()["analysis"]["verdict"] == "REQUEST_CHANGES"
