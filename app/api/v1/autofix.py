"""FastAPI endpoints for Agentic Multi-Step Verified Auto-PRs."""

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.v1.models import validate_firestore_doc_id
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser, Role
from app.auth.rbac import require_role
from app.autofix.agent import AutoPRAgent, get_auto_pr_agent
from app.autofix.models import (
    AutoPRCreateRequest,
    AutoPRPlan,
    AutoPRPlanRequest,
    AutoPRResult,
)
from app.core.rate_limiter import check_api_rate_limit
from app.storage.service import StorageService, get_storage_service

router = APIRouter(prefix="/autofix", tags=["Agentic Auto-PRs"])


@router.post(
    "/plan",
    response_model=AutoPRPlan,
    summary="Build and verify a multi-step Auto-PR patch plan for a stored review",
    dependencies=[Depends(check_api_rate_limit)],
)
async def plan_auto_pr(
    req: AutoPRPlanRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
    agent: AutoPRAgent = Depends(get_auto_pr_agent),
) -> AutoPRPlan:
    validate_firestore_doc_id(req.review_id, "review_id")
    review = await storage.get_review(req.review_id)
    if not review:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review '{req.review_id}' not found",
        )
    if not user.is_reviewer_or_above and user.user_id != review.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you can only plan Auto-PRs for your own reviews",
        )
    return agent.build_plan(
        review=review,
        file_contents=req.file_contents,
        finding_indices=req.finding_indices,
    )


@router.post(
    "/create-pr",
    response_model=AutoPRResult,
    summary="Open an isolated Draft PR/MR for verified fixes (Reviewer/Admin, opt-in)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def create_auto_pr(
    req: AutoPRCreateRequest,
    user: AuthenticatedUser = Depends(require_role(Role.REVIEWER)),
    storage: StorageService = Depends(get_storage_service),
    agent: AutoPRAgent = Depends(get_auto_pr_agent),
) -> AutoPRResult:
    validate_firestore_doc_id(req.review_id, "review_id")
    review = await storage.get_review(req.review_id)
    if not review:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review '{req.review_id}' not found",
        )
    try:
        return await agent.execute_auto_pr(
            request=req,
            review=review,
            actor_user_id=user.user_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
