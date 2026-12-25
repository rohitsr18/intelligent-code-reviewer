"""Hardened Firestore persistence layer with transactional RMW, native TTL Timestamps,
fail-closed tenant filters, batched GDPR deletions, and projected exports."""

import asyncio
import logging
import threading
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import get_settings
from app.storage.models import (
    DeveloperGrowthProfile,
    ReviewDocument,
    ReviewFeedback,
    ReviewSessionDocument,
    SessionRevisionItem,
)

logger = logging.getLogger(__name__)

_DEFAULT_IN_MEMORY_MAX_ITEMS = 1_000
_MAX_SESSION_REVISIONS = 200
_MAX_RECOMMENDED_SKILLS = 50
_FIRESTORE_BATCH_LIMIT = 500


def _is_real_firestore_client(client: Any) -> bool:
    """True only for genuine google.cloud.firestore.Client instances (avoids MagicMock retry hangs)."""
    try:
        from google.cloud import firestore

        return isinstance(client, firestore.Client)
    except Exception:
        return False


def _ensure_expiry(dt: datetime, retention_days: int) -> datetime:
    base = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return base + timedelta(days=max(1, int(retention_days)))


def _project_review_for_export(doc: ReviewDocument) -> Dict[str, Any]:
    data = doc.model_dump(mode="json")
    data.pop("secured_prompt", None)
    return data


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
        self,
        review_id: str,
        rating: int,
        feedback: Optional[str],
        helpful: bool,
        author_user_id: Optional[str] = None,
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
    *,
    allow_email_update: bool = True,
) -> DeveloperGrowthProfile:
    if profile is None:
        profile = DeveloperGrowthProfile(user_id=user_id, email=email)
    elif allow_email_update and email and profile.email != email:
        profile.email = email

    profile.total_reviews += 1
    lang = review.language.lower()
    profile.languages_used[lang] = profile.languages_used.get(lang, 0) + 1

    overall_score: Optional[int] = None
    if review.analysis and isinstance(review.analysis, dict):
        raw_score = review.analysis.get("overall_score")
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
            overall_score = max(0, min(100, int(raw_score)))
        for f in review.analysis.get("findings") or []:
            if isinstance(f, dict):
                cat = str(f.get("category", "other"))
                profile.recurring_weaknesses[cat] = profile.recurring_weaknesses.get(cat, 0) + 1
        for tip in review.analysis.get("growth_tips") or []:
            if isinstance(tip, dict):
                topic = tip.get("topic")
                if topic and topic not in profile.recommended_skills:
                    profile.recommended_skills.append(str(topic)[:120])
        if len(profile.recommended_skills) > _MAX_RECOMMENDED_SKILLS:
            profile.recommended_skills = profile.recommended_skills[-_MAX_RECOMMENDED_SKILLS:]

    if overall_score is not None:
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
                "language": lang,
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
    """Idempotently updates profile feedback average, clamped strictly to [1.0, 5.0]."""
    if previous_rating is not None and profile.total_feedback_given > 0:
        total = profile.total_feedback_given
        current_avg = profile.average_feedback_rating or float(previous_rating)
        updated_sum = (current_avg * total) - previous_rating + new_rating
        avg = round(updated_sum / total, 2)
    else:
        profile.total_feedback_given += 1
        if profile.average_feedback_rating is None or profile.total_feedback_given == 1:
            avg = float(new_rating)
        else:
            total = profile.total_feedback_given
            avg = round(((profile.average_feedback_rating * (total - 1)) + new_rating) / total, 2)
    profile.average_feedback_rating = max(1.0, min(5.0, avg))
    profile.updated_at = datetime.now(timezone.utc)
    return profile


def _validate_tenant_filter(user_id: Optional[str]) -> None:
    if user_id is not None and user_id == "":
        raise ValueError("user_id filter cannot be empty string")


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
        settings = get_settings()
        if review.expires_at is None:
            review.expires_at = _ensure_expiry(review.submitted_at, settings.review_retention_days)
        already_exists = review.review_id in self._reviews
        self._put_bounded(self._reviews, review.review_id, review)
        if not already_exists:
            await self.update_growth_profile(
                user_id=review.user_id,
                email=review.submitted_by,
                review=review,
            )
        return True

    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        doc = self._reviews.get(review_id)
        if doc is not None:
            self._reviews.move_to_end(review_id)
        return doc

    async def list_reviews(
        self,
        user_id: Optional[str] = None,
        language: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> Tuple[List[ReviewDocument], int]:
        _validate_tenant_filter(user_id)
        safe_offset = max(0, int(offset))
        safe_limit = max(1, min(int(limit), 100))

        items = list(self._reviews.values())
        if user_id is not None:
            items = [r for r in items if r.user_id == user_id]
        if language:
            items = [r for r in items if r.language.lower() == language.lower()]
        if status:
            items = [r for r in items if r.status.lower() == status.lower()]

        items.sort(key=lambda r: r.submitted_at, reverse=True)
        total = len(items)
        return items[safe_offset : safe_offset + safe_limit], total

    async def save_review_feedback(
        self,
        review_id: str,
        rating: int,
        feedback: Optional[str],
        helpful: bool,
        author_user_id: Optional[str] = None,
    ) -> Optional[ReviewDocument]:
        review = self._reviews.get(review_id)
        if not review:
            return None

        prev_rating = (
            review.feedback.rating
            if review.feedback
            and (author_user_id is None or review.feedback.author_user_id in (None, review.user_id))
            else None
        )
        review.feedback = ReviewFeedback(
            rating=rating,
            feedback=feedback,
            helpful=helpful,
            author_user_id=author_user_id or review.user_id,
            submitted_at=datetime.now(timezone.utc),
        )

        # Only credit owner's `total_feedback_given` when the owner themselves rated it
        if author_user_id is None or author_user_id == review.user_id:
            profile = self._profiles.get(review.user_id)
            if profile:
                _apply_feedback_to_profile(profile, new_rating=rating, previous_rating=prev_rating)

        return review

    async def get_growth_profile(self, user_id: str) -> Optional[DeveloperGrowthProfile]:
        profile = self._profiles.get(user_id)
        if profile is not None:
            self._profiles.move_to_end(user_id)
        return profile

    async def update_growth_profile(
        self, user_id: str, email: str, review: ReviewDocument
    ) -> DeveloperGrowthProfile:
        profile = _apply_review_to_profile(self._profiles.get(user_id), user_id, email, review)
        self._put_bounded(self._profiles, user_id, profile)
        return profile

    async def create_session(self, session: ReviewSessionDocument) -> ReviewSessionDocument:
        settings = get_settings()
        if session.expires_at is None:
            session.expires_at = _ensure_expiry(session.created_at, settings.review_retention_days)
        self._put_bounded(self._sessions, session.session_id, session)
        return session

    async def get_session(self, session_id: str) -> Optional[ReviewSessionDocument]:
        sess = self._sessions.get(session_id)
        if sess is not None:
            self._sessions.move_to_end(session_id)
        return sess

    async def add_session_revision(
        self, session_id: str, revision: SessionRevisionItem
    ) -> Optional[ReviewSessionDocument]:
        session = self._sessions.get(session_id)
        if not session:
            return None
        if len(session.revisions) >= _MAX_SESSION_REVISIONS:
            raise ValueError(f"Session reached maximum revision limit ({_MAX_SESSION_REVISIONS})")
        revision.revision_index = len(session.revisions) + 1
        session.revisions.append(revision)
        session.updated_at = datetime.now(timezone.utc)
        return session

    async def export_user_data(self, user_id: str) -> Dict[str, object]:
        reviews = [
            _project_review_for_export(r) for r in self._reviews.values() if r.user_id == user_id
        ]
        authored_feedback = [
            {
                "review_id": r.review_id,
                "feedback": r.feedback.model_dump(mode="json"),
            }
            for r in self._reviews.values()
            if r.user_id != user_id and r.feedback and r.feedback.author_user_id == user_id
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
            "authored_feedback": authored_feedback,
        }

    async def delete_user_data(self, user_id: str) -> Dict[str, int]:
        rev_ids = [rid for rid, r in self._reviews.items() if r.user_id == user_id]
        for rid in rev_ids:
            self._reviews.pop(rid, None)
        feedback_cleared = 0
        for r in self._reviews.values():
            if r.feedback and r.feedback.author_user_id == user_id:
                r.feedback = None
                feedback_cleared += 1
        sess_ids = [sid for sid, s in self._sessions.items() if s.user_id == user_id]
        for sid in sess_ids:
            self._sessions.pop(sid, None)
        profile_deleted = 1 if self._profiles.pop(user_id, None) is not None else 0
        return {
            "reviews_deleted": len(rev_ids),
            "sessions_deleted": len(sess_ids),
            "profiles_deleted": profile_deleted,
            "feedback_cleared": feedback_cleared,
        }

    def reset(self) -> None:
        self._reviews.clear()
        self._profiles.clear()
        self._sessions.clear()


class ProductionFirestoreBackend(BaseFirestoreBackend):
    """Production Firestore client with thread-safe init, native Timestamps/TTL, transactions, and batched erasure."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._fallback = InMemoryFirestoreBackend()
        self._client: Any = None
        self._initialized = False
        self._last_init_fail_at: float = 0.0
        self._init_lock = threading.Lock()

    def _get_client_sync(self):
        if self._client is not None:
            return self._client
        if self._initialized:
            if self._last_init_fail_at == 0.0:
                return None
            if (time.monotonic() - self._last_init_fail_at) < 30.0:
                return None
        with self._init_lock:
            if self._client is not None:
                return self._client
            if self._initialized and (
                self._last_init_fail_at == 0.0
                or (time.monotonic() - self._last_init_fail_at) < 30.0
            ):
                return None
            try:
                from google.cloud import firestore

                self._client = firestore.Client(project=self.settings.gcp_project_id)
                self._initialized = True
                self._last_init_fail_at = 0.0
            except Exception as e:
                self._initialized = True
                self._last_init_fail_at = time.monotonic()
                if self.settings.is_production:
                    logger.error(
                        "Firestore initialization failed in production (%s)", type(e).__name__
                    )
                else:
                    logger.warning(
                        "Firestore unavailable (%s); using bounded in-memory store.",
                        type(e).__name__,
                    )
                self._client = None
        return self._client

    def _allow_fallback(self) -> bool:
        return not self.settings.is_production

    def _doc_to_firestore(self, model_obj) -> Dict[str, Any]:
        """Stores native Python UTC datetimes so Firestore persists real Timestamps (TTL-compatible)."""
        return model_obj.model_dump(mode="python")

    async def save_review(self, review: ReviewDocument) -> bool:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.save_review(review)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        if review.expires_at is None:
            review.expires_at = _ensure_expiry(
                review.submitted_at, self.settings.review_retention_days
            )

        def _write():
            rev_ref = client.collection(self.settings.firestore_collection_reviews).document(
                review.review_id
            )
            user_ref = client.collection(self.settings.firestore_collection_users).document(
                review.user_id
            )

            if _is_real_firestore_client(client):
                from google.cloud import firestore

                @firestore.transactional
                def _txn_fn(txn):
                    # Firestore requires ALL reads strictly before ALL writes in a transaction.
                    existing = rev_ref.get(transaction=txn)
                    prof_snap = user_ref.get(transaction=txn) if not existing.exists else None
                    txn.set(rev_ref, self._doc_to_firestore(review))
                    if not existing.exists and prof_snap is not None:
                        prof = (
                            DeveloperGrowthProfile.model_validate(prof_snap.to_dict())
                            if prof_snap.exists and prof_snap.to_dict() is not None
                            else None
                        )
                        updated = _apply_review_to_profile(
                            prof,
                            review.user_id,
                            review.submitted_by,
                            review,
                            allow_email_update=(not review.session_id),
                        )
                        txn.set(user_ref, self._doc_to_firestore(updated))

                _txn_fn(client.transaction())
                return

            already_exists = bool(getattr(rev_ref.get(), "exists", False))
            prof_snap = user_ref.get() if not already_exists else None
            rev_ref.set(self._doc_to_firestore(review))
            if not already_exists and prof_snap is not None:
                prof = (
                    DeveloperGrowthProfile.model_validate(prof_snap.to_dict())
                    if prof_snap.exists and prof_snap.to_dict() is not None
                    else None
                )
                updated = _apply_review_to_profile(
                    prof,
                    review.user_id,
                    review.submitted_by,
                    review,
                    allow_email_update=(not review.session_id),
                )
                user_ref.set(self._doc_to_firestore(updated))

        try:
            await asyncio.to_thread(_write)
            return True
        except Exception as e:
            logger.error("Firestore save_review error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.save_review(review)
            raise

    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_review(review_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read():
            doc = (
                client.collection(self.settings.firestore_collection_reviews)
                .document(review_id)
                .get()
            )
            if doc.exists and doc.to_dict() is not None:
                return ReviewDocument.model_validate(doc.to_dict())
            return None

        try:
            return await asyncio.to_thread(_read)
        except Exception as e:
            logger.error("Firestore get_review error (%s)", type(e).__name__)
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
        _validate_tenant_filter(user_id)
        safe_offset = max(0, int(offset))
        safe_limit = max(1, min(int(limit), 100))

        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.list_reviews(
                    user_id, language, status, safe_limit, safe_offset
                )
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _query():
            query = client.collection(self.settings.firestore_collection_reviews)
            if user_id is not None:
                query = query.where("user_id", "==", user_id)
            if language:
                query = query.where("language", "==", language.lower())
            if status:
                query = query.where("status", "==", status.lower())

            total_count = None
            if hasattr(query, "count"):
                try:
                    agg = query.count().get()
                    total_count = int(agg[0][0].value)
                except Exception:
                    total_count = None

            docs = list(
                query.order_by("submitted_at", direction="DESCENDING")
                .offset(safe_offset)
                .limit(safe_limit + 1)
                .stream()
            )
            has_more = len(docs) > safe_limit
            page_docs = docs[:safe_limit]
            results = [
                ReviewDocument.model_validate(d.to_dict())
                for d in page_docs
                if d.to_dict() is not None
            ]
            if total_count is None:
                total_count = safe_offset + len(results) + (1 if has_more else 0)
            return results, total_count

        try:
            return await asyncio.to_thread(_query)
        except Exception as e:
            logger.error("Firestore list_reviews error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.list_reviews(
                    user_id, language, status, safe_limit, safe_offset
                )
            raise

    async def save_review_feedback(
        self,
        review_id: str,
        rating: int,
        feedback: Optional[str],
        helpful: bool,
        author_user_id: Optional[str] = None,
    ) -> Optional[ReviewDocument]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.save_review_feedback(
                    review_id, rating, feedback, helpful, author_user_id=author_user_id
                )
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _update():
            rev_ref = client.collection(self.settings.firestore_collection_reviews).document(
                review_id
            )

            def _apply(txn=None):
                # Read review AND user profile strictly before issuing any transaction writes.
                snap = rev_ref.get(transaction=txn) if txn is not None else rev_ref.get()
                if not snap.exists or snap.to_dict() is None:
                    return None
                existing = ReviewDocument.model_validate(snap.to_dict())
                effective_author = author_user_id or existing.user_id
                user_ref = None
                user_snap = None
                if effective_author == existing.user_id:
                    user_ref = client.collection(self.settings.firestore_collection_users).document(
                        existing.user_id
                    )
                    user_snap = user_ref.get(transaction=txn) if txn is not None else user_ref.get()

                prev_rating = (
                    existing.feedback.rating
                    if existing.feedback
                    and existing.feedback.author_user_id in (None, existing.user_id)
                    else None
                )
                new_fb = ReviewFeedback(
                    rating=rating,
                    feedback=feedback,
                    helpful=helpful,
                    author_user_id=effective_author,
                    submitted_at=datetime.now(timezone.utc),
                )
                if txn is not None:
                    txn.update(rev_ref, {"feedback": self._doc_to_firestore(new_fb)})
                else:
                    rev_ref.update({"feedback": self._doc_to_firestore(new_fb)})
                existing.feedback = new_fb

                if (
                    user_ref is not None
                    and user_snap is not None
                    and user_snap.exists
                    and user_snap.to_dict() is not None
                ):
                    profile = DeveloperGrowthProfile.model_validate(user_snap.to_dict())
                    _apply_feedback_to_profile(
                        profile, new_rating=rating, previous_rating=prev_rating
                    )
                    if txn is not None:
                        txn.set(user_ref, self._doc_to_firestore(profile))
                    else:
                        user_ref.set(self._doc_to_firestore(profile))
                return existing

            if _is_real_firestore_client(client):
                from google.cloud import firestore

                @firestore.transactional
                def _txn_fn(txn):
                    return _apply(txn)

                return _txn_fn(client.transaction())
            return _apply(None)

        try:
            return await asyncio.to_thread(_update)
        except Exception as e:
            logger.error("Firestore feedback update error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.save_review_feedback(
                    review_id, rating, feedback, helpful, author_user_id=author_user_id
                )
            raise

    async def get_growth_profile(self, user_id: str) -> Optional[DeveloperGrowthProfile]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_growth_profile(user_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read():
            doc = (
                client.collection(self.settings.firestore_collection_users).document(user_id).get()
            )
            if doc.exists and doc.to_dict() is not None:
                return DeveloperGrowthProfile.model_validate(doc.to_dict())
            return None

        try:
            return await asyncio.to_thread(_read)
        except Exception as e:
            logger.error("Firestore get_growth_profile error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.get_growth_profile(user_id)
            raise

    async def update_growth_profile(
        self, user_id: str, email: str, review: ReviewDocument
    ) -> DeveloperGrowthProfile:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.update_growth_profile(user_id, email, review)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _rmw():
            doc_ref = client.collection(self.settings.firestore_collection_users).document(user_id)
            snap = doc_ref.get()
            existing = (
                DeveloperGrowthProfile.model_validate(snap.to_dict())
                if (snap.exists and snap.to_dict())
                else None
            )
            updated = _apply_review_to_profile(existing, user_id, email, review)
            doc_ref.set(self._doc_to_firestore(updated))
            return updated

        try:
            return await asyncio.to_thread(_rmw)
        except Exception as e:
            logger.error("Firestore update_growth_profile error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.update_growth_profile(user_id, email, review)
            raise

    async def create_session(self, session: ReviewSessionDocument) -> ReviewSessionDocument:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.create_session(session)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        if session.expires_at is None:
            session.expires_at = _ensure_expiry(
                session.created_at, self.settings.review_retention_days
            )

        def _write():
            client.collection(self.settings.firestore_collection_sessions).document(
                session.session_id
            ).set(self._doc_to_firestore(session))

        try:
            await asyncio.to_thread(_write)
            return session
        except Exception as e:
            logger.error("Firestore create_session error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.create_session(session)
            raise

    async def get_session(self, session_id: str) -> Optional[ReviewSessionDocument]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_session(session_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _read():
            doc = (
                client.collection(self.settings.firestore_collection_sessions)
                .document(session_id)
                .get()
            )
            if doc.exists and doc.to_dict() is not None:
                return ReviewSessionDocument.model_validate(doc.to_dict())
            return None

        try:
            return await asyncio.to_thread(_read)
        except Exception as e:
            logger.error("Firestore get_session error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.get_session(session_id)
            raise

    async def add_session_revision(
        self, session_id: str, revision: SessionRevisionItem
    ) -> Optional[ReviewSessionDocument]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.add_session_revision(session_id, revision)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _rmw():
            doc_ref = client.collection(self.settings.firestore_collection_sessions).document(
                session_id
            )

            def _apply(txn=None):
                snap = doc_ref.get(transaction=txn) if txn is not None else doc_ref.get()
                if not snap.exists or snap.to_dict() is None:
                    return None
                session = ReviewSessionDocument.model_validate(snap.to_dict())
                if len(session.revisions) >= _MAX_SESSION_REVISIONS:
                    raise ValueError(
                        f"Session reached maximum revision limit ({_MAX_SESSION_REVISIONS})"
                    )
                revision.revision_index = len(session.revisions) + 1
                session.revisions.append(revision)
                session.updated_at = datetime.now(timezone.utc)
                if txn is not None:
                    txn.set(doc_ref, self._doc_to_firestore(session))
                else:
                    doc_ref.set(self._doc_to_firestore(session))
                return session

            if _is_real_firestore_client(client):
                from google.cloud import firestore

                @firestore.transactional
                def _txn_fn(txn):
                    return _apply(txn)

                return _txn_fn(client.transaction())
            return _apply(None)

        try:
            return await asyncio.to_thread(_rmw)
        except ValueError:
            raise
        except Exception as e:
            logger.error("Firestore add_session_revision error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.add_session_revision(session_id, revision)
            raise

    async def export_user_data(self, user_id: str) -> Dict[str, object]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.export_user_data(user_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _export():
            reviews = []
            for d in (
                client.collection(self.settings.firestore_collection_reviews)
                .where("user_id", "==", user_id)
                .stream()
            ):
                raw = d.to_dict()
                if raw is not None:
                    reviews.append(_project_review_for_export(ReviewDocument.model_validate(raw)))
            sessions = []
            for d in (
                client.collection(self.settings.firestore_collection_sessions)
                .where("user_id", "==", user_id)
                .stream()
            ):
                raw = d.to_dict()
                if raw is not None:
                    sessions.append(
                        ReviewSessionDocument.model_validate(raw).model_dump(mode="json")
                    )
            prof_doc = (
                client.collection(self.settings.firestore_collection_users).document(user_id).get()
            )
            prof_dict = prof_doc.to_dict() if prof_doc.exists else None
            profile = (
                DeveloperGrowthProfile.model_validate(prof_dict).model_dump(mode="json")
                if prof_dict is not None
                else None
            )
            authored_feedback = []
            for d in (
                client.collection(self.settings.firestore_collection_reviews)
                .where("feedback.author_user_id", "==", user_id)
                .stream()
            ):
                raw = d.to_dict()
                if raw is not None and raw.get("user_id") != user_id and raw.get("feedback"):
                    authored_feedback.append(
                        {"review_id": raw.get("review_id"), "feedback": raw.get("feedback")}
                    )
            return {
                "user_id": user_id,
                "profile": profile,
                "reviews": reviews,
                "sessions": sessions,
                "authored_feedback": authored_feedback,
            }

        return await asyncio.to_thread(_export)

    async def delete_user_data(self, user_id: str) -> Dict[str, int]:
        client = await asyncio.to_thread(self._get_client_sync)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.delete_user_data(user_id)
            raise RuntimeError("Persistent Firestore backend unavailable in production")

        def _delete_refs(refs: List[Any]) -> None:
            if not refs:
                return
            if _is_real_firestore_client(client):
                for start in range(0, len(refs), _FIRESTORE_BATCH_LIMIT):
                    batch = client.batch()
                    for r in refs[start : start + _FIRESTORE_BATCH_LIMIT]:
                        batch.delete(r)
                    batch.commit()
                return
            for r in refs:
                r.delete()

        def _delete():
            rev_docs = list(
                client.collection(self.settings.firestore_collection_reviews)
                .where("user_id", "==", user_id)
                .stream()
            )
            sess_docs = list(
                client.collection(self.settings.firestore_collection_sessions)
                .where("user_id", "==", user_id)
                .stream()
            )
            prof_ref = client.collection(self.settings.firestore_collection_users).document(user_id)
            prof_exists = prof_ref.get().exists

            fb_docs = list(
                client.collection(self.settings.firestore_collection_reviews)
                .where("feedback.author_user_id", "==", user_id)
                .stream()
            )
            fb_cleared = 0
            for d in fb_docs:
                raw = d.to_dict()
                if raw is not None and raw.get("user_id") != user_id:
                    d.reference.update({"feedback": None})
                    fb_cleared += 1
            refs = [d.reference for d in rev_docs] + [d.reference for d in sess_docs]
            if prof_exists:
                refs.append(prof_ref)
            _delete_refs(refs)
            return {
                "reviews_deleted": len(rev_docs),
                "sessions_deleted": len(sess_docs),
                "profiles_deleted": 1 if prof_exists else 0,
                "feedback_cleared": fb_cleared,
            }

        return await asyncio.to_thread(_delete)


_firestore_instance: Optional[BaseFirestoreBackend] = None


def get_firestore_backend() -> BaseFirestoreBackend:
    global _firestore_instance
    if _firestore_instance is None:
        settings = get_settings()
        if settings.environment.strip().lower() in ("test", "testing"):
            _firestore_instance = InMemoryFirestoreBackend()
        else:
            _firestore_instance = ProductionFirestoreBackend()
    return _firestore_instance
