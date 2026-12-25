import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status

from app.analytics.models import HistoricalRule, RuleIngestResult
from app.analytics.service import HistoricalLearningService, get_historical_learning_service
from app.api.v1.models import validate_firestore_doc_id
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser, Role
from app.auth.rbac import require_role
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/rules", tags=["Historical Rules & Learning"])


@router.post(
    "/upload-csv",
    response_model=RuleIngestResult,
    status_code=status.HTTP_201_CREATED,
    summary="Upload CSV of team historical coding rules",
    dependencies=[Depends(check_api_rate_limit)],
)
async def upload_rules_csv(
    file: UploadFile = File(
        ...,
        description="CSV file with columns: rule_id,title,language,category,severity,pattern_or_anti_pattern,guidance,tags",
    ),
    user: AuthenticatedUser = Depends(require_role(Role.REVIEWER)),
    service: HistoricalLearningService = Depends(get_historical_learning_service),
) -> RuleIngestResult:
    """Ingests custom team rules and historical anti-patterns from a CSV file into BigQuery.

    Requires REVIEWER or ADMIN privileges.
    """
    filename = file.filename or ""
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be a valid .csv file",
        )

    settings = get_settings()
    # Read at most limit + 1 bytes to prevent unbounded memory exhaustion
    content_bytes = await file.read(settings.max_csv_upload_bytes + 1)
    if len(content_bytes) > settings.max_csv_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"CSV file exceeds maximum allowed size of {settings.max_csv_upload_bytes} bytes",
        )
    try:
        csv_text = content_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV file must be UTF-8 encoded",
        ) from exc

    result = await service.ingest_csv(
        csv_content=csv_text,
        created_by=user.email,
    )

    if result.imported_count == 0 and result.errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"message": "Failed to import rules from CSV", "errors": result.errors},
        )

    logger.info(
        "AUDIT rules_csv_upload actor=%s imported=%d rejected=%d",
        user.user_id,
        result.imported_count,
        result.rejected_count,
    )
    return result


@router.get(
    "",
    response_model=List[HistoricalRule],
    summary="List active historical rules",
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_rules(
    language: Optional[str] = Query(
        None,
        max_length=32,
        description="Filter rules by programming language (e.g. python, typescript)",
    ),
    user: AuthenticatedUser = Depends(get_current_user),
    service: HistoricalLearningService = Depends(get_historical_learning_service),
) -> List[HistoricalRule]:
    """Retrieves active coding standards and anti-pattern rules.

    Accessible to all authenticated engineers. Masks creator email for non-reviewers.
    """
    rules = await service.get_enrichment_rules(language=language or "")
    if user.is_reviewer_or_above:
        return rules
    return [
        r.model_copy(update={"created_by": "team-policy"}) if "@" in (r.created_by or "") else r
        for r in rules
    ]


@router.get(
    "/analytics",
    response_model=List[Dict[str, Any]],
    summary="Retrieve review analytical events",
    dependencies=[Depends(check_api_rate_limit)],
)
async def get_review_analytics(
    user_id: Optional[str] = Query(
        None, min_length=1, max_length=128, description="Filter by user ID (reviewer/admin only)"
    ),
    limit: int = Query(50, ge=1, le=100),
    user: AuthenticatedUser = Depends(get_current_user),
    service: HistoricalLearningService = Depends(get_historical_learning_service),
) -> List[Dict[str, Any]]:
    """Retrieves review event metrics for Looker Studio telemetry inspection."""
    if user.is_reviewer_or_above:
        if user_id is not None:
            validate_firestore_doc_id(user_id, "user_id")
        target_user_id = user_id
        if target_user_id != user.user_id:
            logger.info(
                "AUDIT cross_user_analytics_read actor=%s target=%s",
                user.user_id,
                target_user_id or "ALL",
            )
    else:
        target_user_id = user.user_id

    return await service.get_user_events(user_id=target_user_id, limit=limit)
