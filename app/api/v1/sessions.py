import logging
import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status

from app.analytics.service import HistoricalLearningService, get_historical_learning_service
from app.api.v1.models import RedactionSummary, UserSessionResponse, validate_firestore_doc_id
from app.api.v1.review import enforce_code_payload_limits, get_prompt_guard, get_sanitizer
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.rate_limiter import check_api_rate_limit
from app.reviewer.engine import BaseReviewEngine, canonicalize_review_result, get_review_engine
from app.reviewer.model_registry import check_model_availability, get_model_spec
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter
from app.reviewer.sast_scanner import SASTScanner
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer
from app.storage.models import (
    CreateSessionRequest,
    ReviewDocument,
    ReviewSessionDocument,
    ReviseSessionRequest,
)
from app.storage.service import StorageService, get_storage_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/sessions", tags=["Sessions"])


@router.get(
    "/me",
    response_model=UserSessionResponse,
    summary="Get current user IAP session info",
    dependencies=[Depends(check_api_rate_limit)],
)
async def get_current_session(
    user: AuthenticatedUser = Depends(get_current_user),
) -> UserSessionResponse:
    return UserSessionResponse(
        user_id=user.user_id,
        email=user.email,
        role=user.role,
        is_admin=user.is_admin,
        hosted_domain=user.hosted_domain,
    )


@router.post(
    "",
    response_model=ReviewSessionDocument,
    status_code=status.HTTP_201_CREATED,
    summary="Create an interactive multi-round code review session",
    dependencies=[Depends(check_api_rate_limit)],
)
async def create_review_session(
    req: CreateSessionRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
    storage: StorageService = Depends(get_storage_service),
) -> ReviewSessionDocument:
    safe_title = sanitizer.sanitize_metadata(req.title) or "Untitled Session"
    return await storage.create_session(
        user_id=user.user_id,
        email=user.email,
        title=safe_title,
        language=req.language,
    )


@router.get(
    "/{session_id}",
    response_model=ReviewSessionDocument,
    summary="Get review session details and revision history replay",
    dependencies=[Depends(check_api_rate_limit)],
)
async def get_review_session(
    session_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
) -> ReviewSessionDocument:
    validate_firestore_doc_id(session_id, "session_id")
    session = await storage.get_session(session_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review session '{session_id}' not found",
        )

    # Developers can view their own sessions; reviewers/admins can view all
    if not user.is_reviewer_or_above and user.user_id != session.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you can only view your own review sessions",
        )

    if user.user_id != session.user_id:
        logger.info(
            "AUDIT cross_user_session_read actor=%s role=%s owner=%s session_id=%s",
            user.user_id,
            user.role.value,
            session.user_id,
            session_id,
        )

    return session


@router.post(
    "/{session_id}/revise",
    response_model=ReviewSessionDocument,
    status_code=status.HTTP_200_OK,
    summary="Submit a code revision in an ongoing review session",
    dependencies=[Depends(check_api_rate_limit)],
)
async def submit_session_revision(
    session_id: str,
    req: ReviseSessionRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
    guard: PromptGuard = Depends(get_prompt_guard),
    engine: BaseReviewEngine = Depends(get_review_engine),
    learning_service: HistoricalLearningService = Depends(get_historical_learning_service),
    storage: StorageService = Depends(get_storage_service),
) -> ReviewSessionDocument:
    validate_firestore_doc_id(session_id, "session_id")
    session = await storage.get_session(session_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review session '{session_id}' not found",
        )

    if not user.is_reviewer_or_above and user.user_id != session.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you can only revise your own review sessions",
        )

    if user.user_id != session.user_id:
        logger.info(
            "AUDIT cross_user_session_revise actor=%s role=%s owner=%s session_id=%s",
            user.user_id,
            user.role.value,
            session.user_id,
            session_id,
        )

    # Enforce payload size and line limits before processing
    enforce_code_payload_limits(req.code)

    # Fail closed if the caller explicitly selected an unavailable external provider
    if req.model:
        from app.core.config import get_settings

        req_spec = get_model_spec(req.model)
        if req_spec is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported model '{req.model}'",
            )
        available, reason = check_model_availability(req_spec, get_settings())
        if not available:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=reason or f"Model '{req_spec.id}' is currently unavailable",
            )

    # 1. Sanitize & guard code and metadata
    sanitization_result = sanitizer.sanitize(req.code)
    context_san = sanitizer.sanitize(req.context) if req.context else None
    filename_san = sanitizer.sanitize(req.filename) if req.filename else None
    safe_context = context_san.sanitized_code if context_san else None
    safe_filename = filename_san.sanitized_code if filename_san else None

    all_redactions = list(sanitization_result.redactions)
    if context_san:
        all_redactions.extend(
            r.model_copy(update={"line_number": None}) for r in context_san.redactions
        )
    if filename_san:
        all_redactions.extend(
            r.model_copy(update={"line_number": None}) for r in filename_san.redactions
        )

    guard_result = guard.inspect_and_wrap(
        code=sanitization_result.sanitized_code,
        language=session.language,
        context=f"{safe_context or f'Session {session_id} revision'}\n{safe_filename or ''}".strip(),
    )

    review_id = str(uuid.uuid4())
    submitted_at = datetime.now(timezone.utc)
    review_status = "accepted"
    if not guard_result.is_safe:
        review_status = "flagged_risk"
    elif all_redactions:
        review_status = "sanitized"

    # 2. Enrich with historical rules
    active_rules = await learning_service.get_enrichment_rules(language=session.language)
    prompt_rules = learning_service.format_rules_for_prompt(active_rules)

    # 3. Static SAST scan on sanitized code
    sast_res = SASTScanner().scan(
        code=sanitization_result.sanitized_code,
        language=session.language,
        filename=safe_filename,
    )
    sast_findings = sast_res.to_review_findings()

    # 4. Block LLM on high-risk prompt injection (>= 0.9); warn on medium-high (0.7–0.89)
    guard_warnings: List[ReviewFinding] = []
    if guard_result.risk_score >= 0.9:
        guard_warnings.append(
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.HIGH,
                title="AI Review Blocked by Prompt-Injection Guard",
                description=(
                    "High-risk prompt injection or invisible control characters were detected "
                    f"(risk_score={guard_result.risk_score}, flags={', '.join(guard_result.flags) or 'HIGH_RISK'}). "
                    "Only deterministic static analysis ran for this revision."
                ),
                rule_id="PROMPT-GUARD-001",
            )
        )
        analysis = ReviewAnalysisResult(
            overall_score=60,
            summary="AI review skipped due to high-risk prompt injection detection; static analysis completed.",
            verdict="REQUEST_CHANGES",
            category_scores={"security": 50},
            findings=guard_warnings + sast_findings,
            model_used="prompt-guard-blocked",
        )
    else:
        if not guard_result.is_safe:
            guard_warnings.append(
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.MEDIUM,
                    title="Prompt-Injection Risk Warning",
                    description=(
                        f"Suspicious instruction-like text detected (risk_score={guard_result.risk_score}, "
                        f"flags={', '.join(guard_result.flags)}). Treat review output with extra caution."
                    ),
                    rule_id="PROMPT-GUARD-WARN-001",
                )
            )
        analysis = await engine.analyze(
            code=guard_result.secured_prompt,
            language=session.language,
            filename=safe_filename,
            context=guard_result.sanitized_context or safe_context,
            rules=prompt_rules,
            model=req.model,
        )
        if analysis and (guard_warnings or sast_findings):
            analysis.findings = guard_warnings + sast_findings + analysis.findings

    if analysis:
        if sast_findings:
            sec_penalty = (
                (sast_res.critical_count * 30)
                + (sast_res.high_count * 15)
                + (sast_res.medium_count * 5)
            )
            if sec_penalty > 0:
                analysis.category_scores["security"] = max(
                    10, analysis.category_scores.get("security", 95) - sec_penalty
                )
                analysis.overall_score = max(20, analysis.overall_score - int(sec_penalty * 0.6))
        analysis = NoiseFilter().filter_and_consolidate(analysis)
        analysis = canonicalize_review_result(analysis)

    # 5. Persist Firestore BEFORE BigQuery to prevent orphan telemetry on failed writes or deleted sessions
    # Attribute the review document strictly to the session owner so owner replay,
    # growth profile email, and GDPR erasure never leak a collaborating reviewer's PII
    review_doc = ReviewDocument(
        review_id=review_id,
        user_id=session.user_id,
        submitted_by=session.email,
        submitted_at=submitted_at,
        status=review_status,
        filename=safe_filename,
        language=session.language,
        original_line_count=sanitization_result.original_line_count,
        sanitized_code=sanitization_result.sanitized_code,
        secured_prompt="",
        redactions=[
            RedactionSummary(
                secret_type=r.secret_type,
                redaction_token=r.redaction_token,
                line_number=r.line_number,
            ).model_dump()
            for r in all_redactions
        ],
        risk_score=guard_result.risk_score,
        is_safe_prompt=guard_result.is_safe,
        flags=guard_result.flags,
        rules_applied_count=len(prompt_rules),
        sast_summary=(
            {
                "language": sast_res.language,
                "total_findings": sast_res.total_findings,
                "critical_count": sast_res.critical_count,
                "high_count": sast_res.high_count,
                "medium_count": sast_res.medium_count,
                "low_count": sast_res.low_count,
                "findings": [f.model_dump() for f in sast_res.findings],
            }
            if sast_res.total_findings > 0
            else None
        ),
        analysis=analysis.model_dump() if analysis else None,
        session_id=session_id,
    )
    saved_ok = await storage.save_review(review_doc)
    if not saved_ok:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Failed to persist review revision",
        )

    summary = analysis.summary if analysis else "Code revised"
    try:
        updated_session = await storage.add_revision(
            session_id=session_id,
            review=review_doc,
            summary=summary,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    if updated_session is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review session '{session_id}' not found",
        )

    # 6. Stream BigQuery telemetry only after Firestore commits succeed
    await learning_service.record_review_event(
        review_id=review_id,
        user_id=session.user_id,
        user_email=session.email,
        language=session.language,
        filename=safe_filename,
        original_line_count=sanitization_result.original_line_count,
        sanitized_secrets_count=len(all_redactions),
        prompt_risk_score=guard_result.risk_score,
        review_status=review_status,
        analysis=analysis,
        rules_applied_count=len(prompt_rules),
    )

    return updated_session
