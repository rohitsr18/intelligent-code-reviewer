import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.storage.firestore import BaseFirestoreBackend, get_firestore_backend
from app.storage.models import (
    DeveloperGrowthProfile,
    PaginatedReviewsResponse,
    ReviewDocument,
    ReviewSessionDocument,
    ReviewSummaryItem,
    SessionRevisionItem,
)

logger = logging.getLogger(__name__)


class StorageService:
    """Orchestrates persistent storage for reviews, sessions, feedback, and developer growth profiles."""

    def __init__(self, backend: Optional[BaseFirestoreBackend] = None) -> None:
        self.backend = backend or get_firestore_backend()

    async def save_review(self, review: ReviewDocument) -> bool:
        return await self.backend.save_review(review)

    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        return await self.backend.get_review(review_id)

    async def list_reviews(
        self,
        user_id: Optional[str] = None,
        language: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> PaginatedReviewsResponse:
        safe_limit = max(1, min(int(limit), 100))
        safe_offset = max(0, int(offset))
        items, total = await self.backend.list_reviews(
            user_id=user_id,
            language=language,
            status=status,
            limit=safe_limit,
            offset=safe_offset,
        )
        has_next = (safe_offset + len(items)) < total
        summaries = [
            ReviewSummaryItem(
                review_id=doc.review_id,
                user_id=doc.user_id,
                submitted_by=doc.submitted_by,
                submitted_at=doc.submitted_at,
                status=doc.status,
                filename=doc.filename,
                language=doc.language,
                original_line_count=doc.original_line_count,
                redactions_count=len(doc.redactions),
                risk_score=doc.risk_score,
                is_safe_prompt=doc.is_safe_prompt,
                overall_score=(
                    doc.analysis.get("overall_score") if isinstance(doc.analysis, dict) else None
                ),
                verdict=doc.analysis.get("verdict") if isinstance(doc.analysis, dict) else None,
                rules_applied_count=doc.rules_applied_count,
                feedback=doc.feedback,
                session_id=doc.session_id,
            )
            for doc in items
        ]
        return PaginatedReviewsResponse(
            items=summaries,
            total=total,
            limit=safe_limit,
            offset=safe_offset,
            has_next=has_next,
        )

    async def add_feedback(
        self,
        review_id: str,
        rating: int,
        feedback: Optional[str] = None,
        helpful: bool = True,
        author_user_id: Optional[str] = None,
    ) -> Optional[ReviewDocument]:
        return await self.backend.save_review_feedback(
            review_id=review_id,
            rating=rating,
            feedback=feedback,
            helpful=helpful,
            author_user_id=author_user_id,
        )

    async def get_growth_profile(self, user_id: str) -> Optional[DeveloperGrowthProfile]:
        return await self.backend.get_growth_profile(user_id)

    async def create_session(
        self, user_id: str, email: str, title: str, language: str
    ) -> ReviewSessionDocument:
        session_id = f"sess-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        session = ReviewSessionDocument(
            session_id=session_id,
            user_id=user_id,
            email=email,
            title=title,
            language=language.lower(),
            created_at=now,
            updated_at=now,
            status="active",
            revisions=[],
        )
        return await self.backend.create_session(session)

    async def get_session(self, session_id: str) -> Optional[ReviewSessionDocument]:
        return await self.backend.get_session(session_id)

    async def add_revision(
        self,
        session_id: str,
        review: ReviewDocument,
        summary: str,
    ) -> Optional[ReviewSessionDocument]:
        session = await self.backend.get_session(session_id)
        if not session:
            return None

        rev_index = len(session.revisions) + 1
        overall_score = 90
        findings_count = 0
        if review.analysis and isinstance(review.analysis, dict):
            raw_score = review.analysis.get("overall_score", 90)
            if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
                overall_score = max(0, min(100, int(raw_score)))
            raw_findings = review.analysis.get("findings") or []
            findings_count = len(raw_findings) if isinstance(raw_findings, list) else 0

        safe_summary = (summary or "")[:500]
        item = SessionRevisionItem(
            revision_index=rev_index,
            review_id=review.review_id,
            submitted_at=datetime.now(timezone.utc),
            filename=review.filename,
            overall_score=overall_score,
            findings_count=findings_count,
            summary=safe_summary,
        )
        return await self.backend.add_session_revision(session_id, item)

    async def export_user_data(self, user_id: str) -> Dict[str, Any]:
        return await self.backend.export_user_data(user_id)

    async def delete_user_data(self, user_id: str) -> Dict[str, int]:
        return await self.backend.delete_user_data(user_id)


_storage_service_instance: Optional[StorageService] = None


def get_storage_service() -> StorageService:
    global _storage_service_instance
    if _storage_service_instance is None:
        _storage_service_instance = StorageService()
    return _storage_service_instance
