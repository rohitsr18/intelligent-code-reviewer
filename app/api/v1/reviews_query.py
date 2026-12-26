import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.v1.models import validate_firestore_doc_id
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit
from app.evals.pr_outcomes import PrOutcomeInput, PrOutcomeStore, get_pr_outcome_store
from app.security.sanitizer import CodeSanitizer
from app.storage.models import (
    PaginatedReviewsResponse,
    ReviewFeedbackRequest,
)
from app.storage.service import StorageService, get_storage_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/reviews", tags=["Reviews Query & Feedback"])


@router.get(
    "",
    response_model=PaginatedReviewsResponse,
    summary="List paginated review submissions with filters",
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_reviews(
    user_id: Optional[str] = Query(
        None, min_length=1, max_length=128, description="Filter by user ID (reviewer/admin only)"
    ),
    language: Optional[str] = Query(None, max_length=32, description="Filter by language"),
    status_filter: Optional[str] = Query(
        None, max_length=32, alias="status", description="Filter by review status"
    ),
    limit: int = Query(20, ge=1, le=100, description="Page limit"),
    offset: int = Query(0, ge=0, le=10_000, description="Page offset"),
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
) -> PaginatedReviewsResponse:
    """Retrieves paginated review submissions.

    Engineers only have access to their own submissions.
    Reviewers and Admins can query all submissions or filter by user_id.
    """
    target_user_id: Optional[str] = user.user_id
    if user.is_reviewer_or_above:
        if user_id is not None:
            validate_firestore_doc_id(user_id, "user_id")
        target_user_id = user_id  # If None, queries across all users
        if target_user_id != user.user_id:
            logger.info(
                "AUDIT cross_user_reviews_list actor=%s target=%s",
                user.user_id,
                target_user_id or "ALL",
            )

    return await storage.list_reviews(
        user_id=target_user_id,
        language=language,
        status=status_filter,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/{review_id}/feedback",
    status_code=status.HTTP_200_OK,
    summary="Submit developer rating and feedback for a review",
    dependencies=[Depends(check_api_rate_limit)],
)
async def submit_feedback(
    review_id: str,
    feedback_req: ReviewFeedbackRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
):
    """Allows developers to rate AI review findings (1-5 stars) and provide feedback.

    Ratings feed into developer growth analytics and model fine-tuning signals.
    """
    validate_firestore_doc_id(review_id, "review_id")
    review = await storage.get_review(review_id)
    if not review:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review '{review_id}' not found",
        )

    # Only submission owner or reviewers/admins can leave feedback
    if not user.is_reviewer_or_above and user.user_id != review.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only provide feedback on your own review submissions",
        )

    settings = get_settings()
    sanitizer = CodeSanitizer(
        entropy_threshold=settings.entropy_threshold,
        scan_secrets=settings.secret_scanning_enabled,
        scan_pii=settings.pii_redaction_enabled,
    )
    safe_feedback = sanitizer.sanitize_metadata(feedback_req.feedback)

    updated = await storage.add_feedback(
        review_id=review_id,
        rating=feedback_req.rating,
        feedback=safe_feedback,
        helpful=feedback_req.helpful,
        author_user_id=user.user_id,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review '{review_id}' not found",
        )

    if user.user_id != review.user_id:
        logger.info(
            "AUDIT cross_user_feedback actor=%s role=%s owner=%s review_id=%s",
            user.user_id,
            user.role.value,
            review.user_id,
            review_id,
        )

    return {
        "review_id": review_id,
        "rating": feedback_req.rating,
        "feedback": safe_feedback,
        "helpful": feedback_req.helpful,
        "message": "Feedback recorded successfully",
    }


@router.post(
    "/{review_id}/finding-outcomes",
    status_code=status.HTTP_200_OK,
    summary="Record a human-labeled PR finding outcome (accepted/dismissed/missed)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def submit_finding_outcome(
    review_id: str,
    req: PrOutcomeInput,
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
    outcome_store: PrOutcomeStore = Depends(get_pr_outcome_store),
):
    """Feeds real-world accepted (TP), dismissed (FP), or missed (FN) labels into nightly evals."""
    validate_firestore_doc_id(review_id, "review_id")
    review = await storage.get_review(review_id)
    if not review:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review '{review_id}' not found",
        )
    if not user.is_reviewer_or_above and user.user_id != review.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only label findings on your own review submissions",
        )
    rec, created = outcome_store.record_outcome(
        review_id=review_id,
        category=req.category,
        outcome=req.outcome,
        actor_email=user.email,
        finding_id=req.finding_id,
        note=req.note,
    )
    logger.info(
        "AUDIT finding_outcome_recorded review_id=%s category=%s outcome=%s created=%s actor=%s",
        review_id,
        rec.category,
        rec.outcome,
        created,
        user.user_id,
    )
    return {
        "outcome_id": rec.outcome_id,
        "review_id": rec.review_id,
        "category": rec.category,
        "outcome": rec.outcome,
        "finding_id": rec.finding_id,
        "updated": not created,
        "recorded_at": rec.recorded_at.isoformat(),
    }
