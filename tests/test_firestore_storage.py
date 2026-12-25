import pytest
from datetime import datetime, timezone
from app.storage.models import (
    ReviewDocument,
    ReviewFeedback,
    DeveloperGrowthProfile,
    ReviewSessionDocument,
    SessionRevisionItem,
)
from app.storage.firestore import InMemoryFirestoreBackend, ProductionFirestoreBackend
from app.storage.service import StorageService


@pytest.mark.asyncio
async def test_firestore_save_and_get_review():
    backend = InMemoryFirestoreBackend()
    service = StorageService(backend=backend)

    review = ReviewDocument(
        review_id="rev-001",
        user_id="dev-1",
        submitted_by="dev1@company.com",
        status="accepted",
        filename="service.py",
        language="python",
        original_line_count=50,
        sanitized_code="def foo(): pass",
        secured_prompt="<untrusted_source_code>\ndef foo(): pass\n</untrusted_source_code>",
        analysis={"overall_score": 92, "findings": [], "growth_tips": [{"topic": "Typing"}]},
    )

    saved = await service.save_review(review)
    assert saved is True

    fetched = await service.get_review("rev-001")
    assert fetched is not None
    assert fetched.review_id == "rev-001"
    assert fetched.user_id == "dev-1"
    assert fetched.language == "python"


@pytest.mark.asyncio
async def test_firestore_pagination_and_filters():
    backend = InMemoryFirestoreBackend()
    service = StorageService(backend=backend)

    # Add 5 reviews for user 1 and 2 reviews for user 2
    for i in range(5):
        await service.save_review(
            ReviewDocument(
                review_id=f"rev-u1-{i}",
                user_id="user-1",
                submitted_by="u1@company.com",
                status="accepted" if i % 2 == 0 else "sanitized",
                language="python" if i < 3 else "typescript",
                sanitized_code="code",
                secured_prompt="prompt",
            )
        )

    for i in range(2):
        await service.save_review(
            ReviewDocument(
                review_id=f"rev-u2-{i}",
                user_id="user-2",
                submitted_by="u2@company.com",
                status="accepted",
                language="python",
                sanitized_code="code",
                secured_prompt="prompt",
            )
        )

    # Page 1 for user-1 with limit 3
    page1 = await service.list_reviews(user_id="user-1", limit=3, offset=0)
    assert page1.total == 5
    assert len(page1.items) == 3
    assert page1.has_next is True

    # Page 2 for user-1 with offset 3
    page2 = await service.list_reviews(user_id="user-1", limit=3, offset=3)
    assert len(page2.items) == 2
    assert page2.has_next is False

    # Filter by language
    py_reviews = await service.list_reviews(user_id="user-1", language="python")
    assert py_reviews.total == 3


@pytest.mark.asyncio
async def test_developer_growth_profile_calculation():
    backend = InMemoryFirestoreBackend()
    service = StorageService(backend=backend)

    # Review 1: score 80, security finding
    await service.save_review(
        ReviewDocument(
            review_id="rev-g1",
            user_id="dev-alice",
            submitted_by="alice@company.com",
            status="accepted",
            language="python",
            sanitized_code="code",
            secured_prompt="prompt",
            analysis={
                "overall_score": 80,
                "findings": [{"category": "security"}],
                "growth_tips": [{"topic": "SQL Sanitization"}],
            },
        )
    )

    # Review 2: score 90, performance finding
    await service.save_review(
        ReviewDocument(
            review_id="rev-g2",
            user_id="dev-alice",
            submitted_by="alice@company.com",
            status="accepted",
            language="python",
            sanitized_code="code",
            secured_prompt="prompt",
            analysis={
                "overall_score": 90,
                "findings": [{"category": "performance"}],
                "growth_tips": [{"topic": "Async I/O"}],
            },
        )
    )

    profile = await service.get_growth_profile("dev-alice")
    assert profile is not None
    assert profile.total_reviews == 2
    assert profile.average_score == 85.0
    assert profile.languages_used["python"] == 2
    assert profile.recurring_weaknesses["security"] == 1
    assert profile.recurring_weaknesses["performance"] == 1
    assert "SQL Sanitization" in profile.recommended_skills
    assert "Async I/O" in profile.recommended_skills
    assert len(profile.score_history) == 2


@pytest.mark.asyncio
async def test_review_feedback_and_rating():
    backend = InMemoryFirestoreBackend()
    service = StorageService(backend=backend)

    review = ReviewDocument(
        review_id="rev-fb",
        user_id="dev-bob",
        submitted_by="bob@company.com",
        status="accepted",
        language="python",
        sanitized_code="code",
        secured_prompt="prompt",
        analysis={"overall_score": 95},
    )
    await service.save_review(review)

    updated = await service.add_feedback(
        review_id="rev-fb",
        rating=5,
        feedback="Very helpful security finding!",
        helpful=True,
    )
    assert updated is not None
    assert updated.feedback is not None
    assert updated.feedback.rating == 5
    assert updated.feedback.feedback == "Very helpful security finding!"

    # Verify user profile feedback aggregation
    profile = await service.get_growth_profile("dev-bob")
    assert profile.total_feedback_given == 1
    assert profile.average_feedback_rating == 5.0


@pytest.mark.asyncio
async def test_review_session_lifecycle():
    backend = InMemoryFirestoreBackend()
    service = StorageService(backend=backend)

    session = await service.create_session(
        user_id="dev-carol",
        email="carol@company.com",
        title="Refactoring Auth Middleware",
        language="python",
    )
    assert session.session_id.startswith("sess-")
    assert session.status == "active"
    assert len(session.revisions) == 0

    # Add revision
    rev_doc = ReviewDocument(
        review_id="rev-c1",
        user_id="dev-carol",
        submitted_by="carol@company.com",
        status="accepted",
        filename="auth.py",
        language="python",
        sanitized_code="code",
        secured_prompt="prompt",
        analysis={"overall_score": 88, "findings": [{"title": "race condition"}]},
    )
    updated_session = await service.add_revision(
        session_id=session.session_id,
        review=rev_doc,
        summary="Initial revision with auth fixes",
    )
    assert len(updated_session.revisions) == 1
    assert updated_session.revisions[0].revision_index == 1
    assert updated_session.revisions[0].overall_score == 88


@pytest.mark.asyncio
async def test_production_firestore_fallback_when_unconfigured():
    backend = ProductionFirestoreBackend()
    review = ReviewDocument(
        review_id="rev-fb-prod",
        user_id="dev-test",
        submitted_by="test@company.com",
        status="accepted",
        language="python",
        sanitized_code="code",
        secured_prompt="prompt",
    )
    saved = await backend.save_review(review)
    assert saved is True
    fetched = await backend.get_review("rev-fb-prod")
    assert fetched is not None
    assert fetched.review_id == "rev-fb-prod"


@pytest.mark.asyncio
async def test_feedback_resubmission_is_idempotent():
    backend = InMemoryFirestoreBackend()
    service = StorageService(backend=backend)
    review = ReviewDocument(
        review_id="rev-idem",
        user_id="dev-idem",
        submitted_by="idem@company.com",
        status="accepted",
        language="python",
        sanitized_code="x = 1",
    )
    await service.save_review(review)
    await service.add_feedback("rev-idem", rating=2, feedback="meh", helpful=False)
    await service.add_feedback("rev-idem", rating=5, feedback="great", helpful=True)

    profile = await service.get_growth_profile("dev-idem")
    assert profile.total_feedback_given == 1
    assert profile.average_feedback_rating == 5.0


@pytest.mark.asyncio
async def test_production_firestore_uses_cloud_state_and_count_aggregation(monkeypatch):
    from unittest.mock import MagicMock

    backend = ProductionFirestoreBackend()
    monkeypatch.setattr(backend.settings, "environment", "production")

    store = {}

    class FakeDoc:
        def __init__(self, doc_id):
            self.doc_id = doc_id

        @property
        def exists(self):
            return self.doc_id in store

        def to_dict(self):
            return store.get(self.doc_id)

        def set(self, data):
            store[self.doc_id] = data

        def get(self):
            return self

        def update(self, patch):
            store[self.doc_id].update(patch)

    class FakeCountVal:
        value = 42

    class FakeQuery:
        def where(self, *a, **k):
            return self

        def order_by(self, *a, **k):
            return self

        def offset(self, *a, **k):
            return self

        def limit(self, *a, **k):
            return self

        def count(self):
            q = MagicMock()
            q.get.return_value = [[FakeCountVal()]]
            return q

        def stream(self):
            return []

    class FakeCollection(FakeQuery):
        def __init__(self, prefix):
            self.prefix = prefix

        def document(self, doc_id):
            return FakeDoc(f"{self.prefix}/{doc_id}")

    fake_client = MagicMock()
    fake_client.collection.side_effect = lambda name: FakeCollection(name)
    backend._client = fake_client
    backend._initialized = True

    rev = ReviewDocument(
        review_id="r1",
        user_id="u1",
        submitted_by="u1@company.com",
        status="accepted",
        language="python",
        sanitized_code="x = 1",
        analysis={"overall_score": 80, "findings": [], "growth_tips": []},
    )
    assert await backend.save_review(rev) is True
    # Must NOT populate in-memory fallback in production
    assert len(backend._fallback._reviews) == 0
    assert "users/u1" in store
    assert store["users/u1"]["total_reviews"] == 1

    # Accurate total count from aggregation query
    _, total = await backend.list_reviews(user_id="u1", limit=10, offset=0)
    assert total == 42

    # Feedback persists rating update back to cloud user profile
    await backend.save_review_feedback("r1", rating=4, feedback="good", helpful=True)
    assert store["users/u1"]["total_feedback_given"] == 1
    assert store["users/u1"]["average_feedback_rating"] == 4.0


@pytest.mark.asyncio
async def test_gdpr_export_and_delete_endpoints(async_client):
    hdr = {"x-mock-user-email": "gdpr@company.com", "x-mock-user-id": "user-gdpr-1"}
    sub = await async_client.post(
        "/api/v1/review/submit",
        json={"code": "def foo(): return 1", "language": "python"},
        headers=hdr,
    )
    assert sub.status_code == 201

    # List returns summary DTO without raw sanitized_code
    lst = await async_client.get("/api/v1/reviews", headers=hdr)
    assert lst.status_code == 200
    item = lst.json()["items"][0]
    assert "sanitized_code" not in item
    assert "secured_prompt" not in item

    exp = await async_client.get("/api/v1/privacy/export", headers=hdr)
    assert exp.status_code == 200
    assert len(exp.json()["reviews"]) >= 1

    dele = await async_client.delete("/api/v1/privacy/me", headers=hdr)
    assert dele.status_code == 200
    assert dele.json()["reviews_deleted"] >= 1

    exp_after = await async_client.get("/api/v1/privacy/export", headers=hdr)
    assert exp_after.json()["reviews"] == []
