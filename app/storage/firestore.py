import asyncio
import logging
from abc import ABC, abstractmethod
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from app.core.config import get_settings
from app.storage.models import (
    ReviewDocument,
    ReviewFeedback,
    DeveloperGrowthProfile,
    ReviewSessionDocument,
    SessionRevisionItem,
)

logger = logging.getLogger(__name__)

_DEFAULT_IN_MEMORY_MAX_ITEMS = 1_000


class BaseFirestoreBackend(ABC):
    @abstractmethod
    async def save_review(self, review: ReviewDocument) -> bool:
        pass

    @abstractmethod
    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        pass

    @abstractmethod
    async def list_reviews(
        self,
        user_id: Optional[str] = None,
        language: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> Tuple[List[ReviewDocument], int]:
        pass

    @abstractmethod
    async def save_review_feedback(
        self, review_id: str, rating: int, feedback: Optional[str], helpful: bool
    ) -> Optional[ReviewDocument]:
        pass

    @abstractmethod
    async def get_growth_profile(self, user_id: str) -> Optional[DeveloperGrowthProfile]:
        pass

    @abstractmethod
    async def update_growth_profile(
        self, user_id: str, email: str, review: ReviewDocument
    ) -> DeveloperGrowthProfile:
        pass

    @abstractmethod
    async def create_session(self, session: ReviewSessionDocument) -> ReviewSessionDocument:
        pass

    @abstractmethod
    async def get_session(self, session_id: str) -> Optional[ReviewSessionDocument]:
        pass

    @abstractmethod
    async def add_session_revision(
        self, session_id: str, revision: SessionRevisionItem
    ) -> Optional[ReviewSessionDocument]:
        pass

    @abstractmethod
    async def export_user_data(self, user_id: str) -> Dict[str, object]:
        pass

    @abstractmethod
    async def delete_user_data(self, user_id: str) -> Dict[str, int]:
        pass


def _apply_review_to_profile(
    profile: Optional[DeveloperGrowthProfile],
    user_id: str,
    email: str,
    review: ReviewDocument,
) -> DeveloperGrowthProfile:
    if profile is None:
        profile = DeveloperGrowthProfile(user_id=user_id, email=email)

    profile.total_reviews += 1
    lang = review.language.lower()
    profile.languages_used[lang] = profile.languages_used.get(lang, 0) + 1

    overall_score = 90
    if review.analysis and isinstance(review.analysis, dict):
        overall_score = int(review.analysis.get("overall_score", 90))
        for f in review.analysis.get("findings", []):
            cat = f.get("category", "other")
            profile.recurring_weaknesses[cat] = profile.recurring_weaknesses.get(cat, 0) + 1
        for tip in review.analysis.get("growth_tips", []):
            topic = tip.get("topic")
            if topic and topic not in profile.recommended_skills:
                profile.recommended_skills.append(topic)

    total_revs = profile.total_reviews
    if total_revs == 1:
        profile.average_score = float(overall_score)
    else:
        profile.average_score = round(
            ((profile.average_score * (total_revs - 1)) + overall_score) / total_revs, 2
        )

    profile.score_history.append(
        {
            "review_id": review.review_id,
            "score": overall_score,
            "timestamp": review.submitted_at.isoformat(),
        }
    )
    if len(profile.score_history) > 50:
        profile.score_history = profile.score_history[-50:]

    profile.updated_at = datetime.now(timezone.utc)
    return profile


def _apply_feedback_to_profile(
    profile: DeveloperGrowthProfile,
    new_rating: int,
    previous_rating: Optional[int] = None,
) -> DeveloperGrowthProfile:
    """Idempotently updates profile feedback average (replaces prior rating on re-submit)."""
    if previous_rating is not None and profile.total_feedback_given > 0:
        total = profile.total_feedback_given
        current_avg = profile.average_feedback_rating or float(previous_rating)
        updated_sum = (current_avg * total) - previous_rating + new_rating
        profile.average_feedback_rating = round(updated_sum / total, 2)
    else:
        profile.total_feedback_given += 1
        if profile.average_feedback_rating is None or profile.total_feedback_given == 1:
            profile.average_feedback_rating = float(new_rating)
        else:
            total = profile.total_feedback_given
            profile.average_feedback_rating = round(
                ((profile.average_feedback_rating * (total - 1)) + new_rating) / total, 2
            )
    profile.updated_at = datetime.now(timezone.utc)
    return profile


class InMemoryFirestoreBackend(BaseFirestoreBackend):
    """Bounded in-memory Firestore emulator for local development and CI tests."""

    def __init__(self, max_items: int = _DEFAULT_IN_MEMORY_MAX_ITEMS) -> None:
        self.max_items = max(1, max_items)
        self._reviews: "OrderedDict[str, ReviewDocument]" = OrderedDict()
        self._profiles: "OrderedDict[str, DeveloperGrowthProfile]" = OrderedDict()
        self._sessions: "OrderedDict[str, ReviewSessionDocument]" = OrderedDict()

    def _put_bounded(self, store: "OrderedDict", key: str, value) -> None:
        if key in store:
            store.move_to_end(key)
        store[key] = value
        while len(store) > self.max_items:
            store.popitem(last=False)

    async def save_review(self, review: ReviewDocument) -> bool:
        self._put_bounded(self._reviews, review.review_id, review)
        await self.update_growth_profile(
            user_id=review.user_id,
            email=review.submitted_by,
            review=review,
        )
        return True

    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        return self._reviews.get(review_id)

    async def list_reviews(
        self,
        user_id: Optional[str] = None,
        language: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> Tuple[List[ReviewDocument], int]:
        items = list(self._reviews.values())
        if user_id:
            items = [r for r in items if r.user_id == user_id]
        if language:
            items = [r for r in items if r.language.lower() == language.lower()]
        if status:
            items = [r for r in items if r.status.lower() == status.lower()]

        items.sort(key=lambda r: r.submitted_at, reverse=True)
        total = len(items)
        return items[offset : offset + limit], total

    async def save_review_feedback(
        self, review_id: str, rating: int, feedback: Optional[str], helpful: bool
    ) -> Optional[ReviewDocument]:
        review = self._reviews.get(review_id)
        if not review:
            return None

        prev_rating = review.feedback.rating if review.feedback else None
        review.feedback = ReviewFeedback(
            rating=rating,
            feedback=feedback,
            helpful=helpful,
            submitted_at=datetime.now(timezone.utc),
        )

        profile = self._profiles.get(review.user_id)
        if profile:
            _apply_feedback_to_profile(profile, new_rating=rating, previous_rating=prev_rating)

        return review

    async def get_growth_profile(self, user_id: str) -> Optional[DeveloperGrowthProfile]:
        return self._profiles.get(user_id)

    async def update_growth_profile(
        self, user_id: str, email: str, review: ReviewDocument
    ) -> DeveloperGrowthProfile:
        profile = _apply_review_to_profile(self._profiles.get(user_id), user_id, email, review)
        self._put_bounded(self._profiles, user_id, profile)
        return profile

    async def create_session(self, session: ReviewSessionDocument) -> ReviewSessionDocument:
        self._put_bounded(self._sessions, session.session_id, session)
        return session

    async def get_session(self, session_id: str) -> Optional[ReviewSessionDocument]:
        return self._sessions.get(session_id)

    async def add_session_revision(
        self, session_id: str, revision: SessionRevisionItem
    ) -> Optional[ReviewSessionDocument]:
        session = self._sessions.get(session_id)
        if not session:
            return None
        session.revisions.append(revision)
        session.updated_at = datetime.now(timezone.utc)
        return session

    async def export_user_data(self, user_id: str) -> Dict[str, object]:
        reviews = [
            r.model_dump(mode="json") for r in self._reviews.values() if r.user_id == user_id
        ]
        sessions = [
            s.model_dump(mode="json") for s in self._sessions.values() if s.user_id == user_id
        ]
        profile = self._profiles.get(user_id)
        return {
            "user_id": user_id,
            "profile": profile.model_dump(mode="json") if profile else None,
            "reviews": reviews,
            "sessions": sessions,
        }

    async def delete_user_data(self, user_id: str) -> Dict[str, int]:
        rev_ids = [rid for rid, r in self._reviews.items() if r.user_id == user_id]
        for rid in rev_ids:
            self._reviews.pop(rid, None)
        sess_ids = [sid for sid, s in self._sessions.items() if s.user_id == user_id]
        for sid in sess_ids:
            self._sessions.pop(sid, None)
        profile_deleted = 1 if self._profiles.pop(user_id, None) is not None else 0
        return {
            "reviews_deleted": len(rev_ids),
            "sessions_deleted": len(sess_ids),
            "profiles_deleted": profile_deleted,
        }

    def reset(self) -> None:
        self._reviews.clear()
        self._profiles.clear()
        self._sessions.clear()


class ProductionFirestoreBackend(BaseFirestoreBackend):
    """Production Firestore client with non-blocking execution and no split-brain overwrites."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._fallback = InMemoryFirestoreBackend()
        self._client = None
        self._initialized = False

    def _get_client(self):
        if self._client is None and not self._initialized:
            try:
                from google.cloud import firestore
                self._client = firestore.Client(project=self.settings.gcp_project_id)
            except Exception as e:
                if self.settings.is_production:
                    logger.error("Firestore initialization failed in production: %s", e)
                else:
                    logger.warning(
                        "Firestore unavailable (%s); using bounded in-memory store.", e
                    )
                self._client = None
            self._initialized = True
        return self._client

    def _allow_fallback(self) -> bool:
        return not self.settings.is_production

    async def save_review(self, review: ReviewDocument) -> bool:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.save_review(review)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _write():
            coll = client.collection(self.settings.firestore_collection_reviews)
            coll.document(review.review_id).set(review.model_dump(mode="json"))

        try:
            await asyncio.to_thread(_write)
            await self.update_growth_profile(
                user_id=review.user_id,
                email=review.submitted_by,
                review=review,
            )
            return True
        except Exception as e:
            logger.error("Firestore save_review error: %s", e)
            if self._allow_fallback():
                return await self._fallback.save_review(review)
            raise

    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_review(review_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read():
            doc = client.collection(self.settings.firestore_collection_reviews).document(review_id).get()
            if doc.exists:
                return ReviewDocument.model_validate(doc.to_dict())
            return None

        try:
            result = await asyncio.to_thread(_read)
            if result is not None:
                return result
            return await self._fallback.get_review(review_id) if self._allow_fallback() else None
        except Exception as e:
            logger.error("Firestore get_review error: %s", e)
            if self._allow_fallback():
                return await self._fallback.get_review(review_id)
            raise

    async def list_reviews(
        self,
        user_id: Optional[str] = None,
        language: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> Tuple[List[ReviewDocument], int]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.list_reviews(user_id, language, status, limit, offset)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _query():
            query = client.collection(self.settings.firestore_collection_reviews)
            if user_id:
                query = query.where("user_id", "==", user_id)
            if language:
                query = query.where("language", "==", language.lower())
            if status:
                query = query.where("status", "==", status.lower())

            # Accurate total count using Firestore aggregation API when available
            total_count = None
            if hasattr(query, "count"):
                try:
                    agg = query.count().get()
                    total_count = int(agg[0][0].value)
                except Exception:
                    total_count = None

            docs = list(
                query.order_by("submitted_at", direction="DESCENDING")
                .offset(offset)
                .limit(limit)
                .stream()
            )
            results = [ReviewDocument.model_validate(d.to_dict()) for d in docs]
            if total_count is None:
                total_count = offset + len(results)
            return results, total_count

        try:
            return await asyncio.to_thread(_query)
        except Exception as e:
            logger.error("Firestore list_reviews error: %s", e)
            if self._allow_fallback():
                return await self._fallback.list_reviews(user_id, language, status, limit, offset)
            raise

    async def save_review_feedback(
        self, review_id: str, rating: int, feedback: Optional[str], helpful: bool
    ) -> Optional[ReviewDocument]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.save_review_feedback(review_id, rating, feedback, helpful)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _update():
            rev_ref = client.collection(self.settings.firestore_collection_reviews).document(review_id)
            snap = rev_ref.get()
            if not snap.exists:
                return None

            existing = ReviewDocument.model_validate(snap.to_dict())
            prev_rating = existing.feedback.rating if existing.feedback else None
            new_fb = ReviewFeedback(
                rating=rating,
                feedback=feedback,
                helpful=helpful,
                submitted_at=datetime.now(timezone.utc),
            )
            rev_ref.update({"feedback": new_fb.model_dump(mode="json")})
            existing.feedback = new_fb

            user_ref = client.collection(self.settings.firestore_collection_users).document(existing.user_id)
            user_snap = user_ref.get()
            if user_snap.exists:
                profile = DeveloperGrowthProfile.model_validate(user_snap.to_dict())
                _apply_feedback_to_profile(profile, new_rating=rating, previous_rating=prev_rating)
                user_ref.set(profile.model_dump(mode="json"))

            return existing

        try:
            return await asyncio.to_thread(_update)
        except Exception as e:
            logger.error("Firestore feedback update error: %s", e)
            if self._allow_fallback():
                return await self._fallback.save_review_feedback(review_id, rating, feedback, helpful)
            raise

    async def get_growth_profile(self, user_id: str) -> Optional[DeveloperGrowthProfile]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_growth_profile(user_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read():
            doc = client.collection(self.settings.firestore_collection_users).document(user_id).get()
            return DeveloperGrowthProfile.model_validate(doc.to_dict()) if doc.exists else None

        try:
            return await asyncio.to_thread(_read)
        except Exception as e:
            logger.error("Firestore get_growth_profile error: %s", e)
            if self._allow_fallback():
                return await self._fallback.get_growth_profile(user_id)
            raise

    async def update_growth_profile(
        self, user_id: str, email: str, review: ReviewDocument
    ) -> DeveloperGrowthProfile:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.update_growth_profile(user_id, email, review)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read_modify_write():
            doc_ref = client.collection(self.settings.firestore_collection_users).document(user_id)
            snap = doc_ref.get()
            existing = DeveloperGrowthProfile.model_validate(snap.to_dict()) if snap.exists else None
            updated = _apply_review_to_profile(existing, user_id, email, review)
            doc_ref.set(updated.model_dump(mode="json"))
            return updated

        try:
            return await asyncio.to_thread(_read_modify_write)
        except Exception as e:
            logger.error("Firestore update_growth_profile error: %s", e)
            if self._allow_fallback():
                return await self._fallback.update_growth_profile(user_id, email, review)
            raise

    async def create_session(self, session: ReviewSessionDocument) -> ReviewSessionDocument:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.create_session(session)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _write():
            client.collection(self.settings.firestore_collection_sessions).document(
                session.session_id
            ).set(session.model_dump(mode="json"))

        try:
            await asyncio.to_thread(_write)
            return session
        except Exception as e:
            logger.error("Firestore create_session error: %s", e)
            if self._allow_fallback():
                return await self._fallback.create_session(session)
            raise

    async def get_session(self, session_id: str) -> Optional[ReviewSessionDocument]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_session(session_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read():
            doc = client.collection(self.settings.firestore_collection_sessions).document(session_id).get()
            return ReviewSessionDocument.model_validate(doc.to_dict()) if doc.exists else None

        try:
            return await asyncio.to_thread(_read)
        except Exception as e:
            logger.error("Firestore get_session error: %s", e)
            if self._allow_fallback():
                return await self._fallback.get_session(session_id)
            raise

    async def add_session_revision(
        self, session_id: str, revision: SessionRevisionItem
    ) -> Optional[ReviewSessionDocument]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.add_session_revision(session_id, revision)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read_modify_write():
            doc_ref = client.collection(self.settings.firestore_collection_sessions).document(session_id)
            snap = doc_ref.get()
            if not snap.exists:
                return None
            session = ReviewSessionDocument.model_validate(snap.to_dict())
            session.revisions.append(revision)
            session.updated_at = datetime.now(timezone.utc)
            doc_ref.set(session.model_dump(mode="json"))
            return session

        try:
            return await asyncio.to_thread(_read_modify_write)
        except Exception as e:
            logger.error("Firestore add_session_revision error: %s", e)
            if self._allow_fallback():
                return await self._fallback.add_session_revision(session_id, revision)
            raise

    async def export_user_data(self, user_id: str) -> Dict[str, object]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.export_user_data(user_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _export():
            reviews = [
                d.to_dict()
                for d in client.collection(self.settings.firestore_collection_reviews)
                .where("user_id", "==", user_id)
                .stream()
            ]
            sessions = [
                d.to_dict()
                for d in client.collection(self.settings.firestore_collection_sessions)
                .where("user_id", "==", user_id)
                .stream()
            ]
            prof_doc = client.collection(self.settings.firestore_collection_users).document(user_id).get()
            return {
                "user_id": user_id,
                "profile": prof_doc.to_dict() if prof_doc.exists else None,
                "reviews": reviews,
                "sessions": sessions,
            }

        return await asyncio.to_thread(_export)

    async def delete_user_data(self, user_id: str) -> Dict[str, int]:
        client = self._get_client()
        if client is None:
            if self._allow_fallback():
                return await self._fallback.delete_user_data(user_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _delete():
            rev_docs = list(
                client.collection(self.settings.firestore_collection_reviews)
                .where("user_id", "==", user_id)
                .stream()
            )
            for doc in rev_docs:
                doc.reference.delete()
            sess_docs = list(
                client.collection(self.settings.firestore_collection_sessions)
                .where("user_id", "==", user_id)
                .stream()
            )
            for doc in sess_docs:
                doc.reference.delete()
            prof_ref = client.collection(self.settings.firestore_collection_users).document(user_id)
            prof_exists = prof_ref.get().exists
            if prof_exists:
                prof_ref.delete()
            return {
                "reviews_deleted": len(rev_docs),
                "sessions_deleted": len(sess_docs),
                "profiles_deleted": 1 if prof_exists else 0,
            }

        return await asyncio.to_thread(_delete)


_firestore_instance: Optional[BaseFirestoreBackend] = None


def get_firestore_backend() -> BaseFirestoreBackend:
    global _firestore_instance
    if _firestore_instance is None:
        settings = get_settings()
        if settings.environment in ("test", "testing"):
            _firestore_instance = InMemoryFirestoreBackend()
        else:
            _firestore_instance = ProductionFirestoreBackend()
    return _firestore_instance
