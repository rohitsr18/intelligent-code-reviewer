"""Review Orchestrator Microservice — coordinates DLP, static analysis, AI review, storage, and telemetry.

Fault-isolation policy:
- security-dlp unavailable/open -> FAIL CLOSED (HTTP 503; never send unredacted code to an LLM).
- static-analysis unavailable -> DEGRADE (emit SYS-ANALYZER-ERR-001 and continue review).
- analytics-rules unavailable -> FAIL OPEN (proceed without team rules; log dropped telemetry).
- storage-privacy unavailable -> DEGRADE (return computed analysis with X-Review-Persisted: false).
"""

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.api.v1.models import (
    RedactionSummary,
    ReviewSubmissionRequest,
    ReviewSubmissionResponse,
    validate_firestore_doc_id,
)
from app.api.v1.review import enforce_code_payload_limits, list_review_models
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit
from app.microservices import (
    ServiceCallError,
    ServiceRegistry,
    create_service_app,
    require_internal_or_iap_user,
)
from app.reviewer.batch_engine import BatchReviewEngine
from app.reviewer.diff_utils import is_unified_diff
from app.reviewer.engine import BaseReviewEngine, get_review_engine
from app.reviewer.model_registry import check_model_availability, get_model_spec
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter
from app.storage.models import ReviewDocument

logger = logging.getLogger(__name__)


class SessionReviseMicroRequest(BaseModel):
    code: str
    filename: Optional[str] = None
    context: Optional[str] = None
    min_severity: str = "low"
    model: Optional[str] = Field(default=None, max_length=128)


def _compute_status(redactions_count: int, risk_score: float, findings: List[ReviewFinding]) -> str:
    if risk_score >= 0.7 or any(f.severity == FindingSeverity.CRITICAL for f in findings):
        return "flagged_risk"
    if redactions_count > 0:
        return "sanitized"
    return "accepted"


def _build_orchestrator_router(registry: ServiceRegistry) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["review-orchestrator"])

    router.add_api_route(
        "/review/models",
        list_review_models,
        methods=["GET"],
    )

    async def _orchestrate_review(
        request: Request,
        response: Response,
        submission: ReviewSubmissionRequest,
        actor: AuthenticatedUser,
        engine: BaseReviewEngine,
        *,
        owner_user_id: Optional[str] = None,
        owner_email: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> ReviewSubmissionResponse:
        enforce_code_payload_limits(submission.code)
        if submission.model:
            spec = get_model_spec(submission.model)
            if spec is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Unsupported model '{submission.model}'.",
                )
            available, reason = check_model_availability(spec, get_settings())
            if not available:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=reason or f"Model '{submission.model}' is not available.",
                )
        req_id = getattr(request.state, "request_id", None)
        degraded: List[str] = []

        # 1. Pre-LLM DLP (STRICT FAIL-CLOSED)
        dlp_client = registry.get("security-dlp")
        if dlp_client is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Security DLP service is not configured; refusing AI review.",
            )
        try:
            san_resp = await dlp_client.post_json(
                "/internal/v1/dlp/sanitize",
                {
                    "code": submission.code,
                    "filename": submission.filename,
                    "context": submission.context,
                },
                request_id=req_id,
            )
        except ServiceCallError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Security DLP unavailable ({type(exc).__name__}); refusing AI review.",
            ) from exc
        if san_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Security DLP rejected or failed sanitization; refusing AI review.",
            )
        san_data = san_resp.json()
        sanitized_code = str(san_data.get("sanitized_code", ""))
        safe_filename = san_data.get("sanitized_filename")
        safe_context = san_data.get("sanitized_context")
        original_line_count = int(san_data.get("original_line_count", 1))
        redactions_raw = san_data.get("redactions") or []
        redaction_summaries = [RedactionSummary.model_validate(r) for r in redactions_raw]

        # 2. Static Analysis (DEGRADE gracefully on outage)
        static_findings: List[ReviewFinding] = []
        pruning_summary: Optional[Dict[str, Any]] = None
        dep_summary: Optional[Dict[str, Any]] = None
        sast_summary: Optional[Dict[str, Any]] = None
        test_summary: Optional[Dict[str, Any]] = None
        intent_summary: Optional[Dict[str, Any]] = None
        drift_summary: Optional[Dict[str, Any]] = None
        arch_summary: Optional[Dict[str, Any]] = None
        effective_language = submission.language.lower() if submission.language else "auto"
        detected_confidence = 1.0 if effective_language != "auto" else 0.0
        detected_by = "user_specified" if effective_language != "auto" else "fallback"
        clean_code = sanitized_code

        static_client = registry.get("static-analysis")
        if static_client is not None:
            try:
                sa_resp = await static_client.post_json(
                    "/internal/v1/analyze/all",
                    {
                        "code": sanitized_code,
                        "language": submission.language,
                        "filename": safe_filename,
                        "context": safe_context,
                    },
                    request_id=req_id,
                )
                if sa_resp.status_code == 200:
                    sa_data = sa_resp.json()
                    effective_language = sa_data.get("effective_language", effective_language)
                    detected_confidence = float(sa_data.get("detected_confidence", 0.0))
                    detected_by = str(sa_data.get("detected_by", "auto"))
                    clean_code = sa_data.get("clean_code") or sanitized_code
                    pruning_summary = sa_data.get("pruning_summary")
                    dep_summary = sa_data.get("dependency_audit")
                    sast_summary = sa_data.get("sast_summary")
                    test_summary = sa_data.get("test_audit_summary")
                    intent_summary = sa_data.get("intent_audit_summary")
                    drift_summary = sa_data.get("contract_drift_summary")
                    arch_summary = sa_data.get("architecture_lint_summary")
                    static_findings = [
                        ReviewFinding.model_validate(f) for f in sa_data.get("findings") or []
                    ]
                    if sa_data.get("errors"):
                        degraded.append("static-analysis-partial")
                else:
                    degraded.append("static-analysis")
            except (ServiceCallError, Exception) as exc:
                logger.warning("Static analysis unavailable (%s); continuing", type(exc).__name__)
                degraded.append("static-analysis")
        else:
            degraded.append("static-analysis")

        if "static-analysis" in degraded:
            static_findings.append(
                ReviewFinding(
                    category=FindingCategory.BUG,
                    severity=FindingSeverity.LOW,
                    title="Static Analysis Service Unavailable",
                    description="Deterministic analyzer service could not be reached; continuing with AI review.",
                    rule_id="SYS-ANALYZER-ERR-001",
                )
            )
        if effective_language == "auto":
            effective_language = "text"

        # 3. PromptGuard (STRICT FAIL-CLOSED)
        try:
            pg_resp = await dlp_client.post_json(
                "/internal/v1/dlp/guard",
                {
                    "code": clean_code,
                    "context": safe_context,
                    "language": effective_language,
                },
                request_id=req_id,
            )
        except ServiceCallError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"PromptGuard unavailable ({type(exc).__name__}); refusing AI review.",
            ) from exc
        if pg_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="PromptGuard failed; refusing AI review.",
            )
        pg_data = pg_resp.json()
        is_safe_prompt = bool(pg_data.get("is_safe", True))
        risk_score = float(pg_data.get("risk_score", 0.0))
        flags = list(pg_data.get("flags") or [])
        secured_prompt = str(pg_data.get("secured_prompt", ""))
        sanitized_context = str(pg_data.get("sanitized_context") or safe_context or "")

        # 4. Analytics Team Rules enrichment (FAIL OPEN)
        prompt_rules: List[str] = []
        analytics_client = registry.get("analytics-rules")
        if analytics_client is not None:
            try:
                rules_resp = await analytics_client.get_json(
                    "/internal/v1/analytics/rules",
                    params={"language": effective_language},
                    request_id=req_id,
                )
                if rules_resp.status_code == 200:
                    prompt_rules = list(rules_resp.json().get("prompt_instructions") or [])
                else:
                    degraded.append("analytics-rules")
            except (ServiceCallError, Exception) as exc:
                logger.warning("Analytics rules unavailable (%s); continuing", type(exc).__name__)
                degraded.append("analytics-rules")

        # 5. AI Review execution (PromptGuard blocks LLM at risk >= 0.9)
        guard_warnings: List[ReviewFinding] = []
        if risk_score >= 0.9:
            guard_warnings.append(
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    title="AI Review Blocked by Prompt-Injection Guard",
                    description=f"High-risk prompt injection detected (risk_score={risk_score}).",
                    rule_id="PROMPT-GUARD-001",
                )
            )
            analysis = ReviewAnalysisResult(
                overall_score=60,
                summary="AI review skipped due to high-risk prompt injection detection; static analysis completed.",
                verdict="REQUEST_CHANGES",
                category_scores={"security": 50},
                findings=list(guard_warnings),
                model_used="prompt-guard-blocked",
                total_files_reviewed=0,
            )
        elif is_unified_diff(clean_code):
            batch = BatchReviewEngine(engine=engine)
            analysis = await batch.analyze_diff_parallel(
                raw_diff=clean_code,
                rules=prompt_rules,
                min_severity=submission.min_severity,
                skip_pruning=True,
                context=sanitized_context,
                model=submission.model,
            )
        else:
            analysis = await engine.analyze(
                code=secured_prompt,
                language=effective_language,
                filename=safe_filename,
                context=sanitized_context,
                rules=prompt_rules,
                min_severity=submission.min_severity,
                model=submission.model,
            )

        merged_findings = list(guard_warnings) + list(static_findings) + list(analysis.findings)
        analysis = NoiseFilter().filter_and_consolidate(
            analysis.model_copy(update={"findings": merged_findings}),
            min_severity=submission.min_severity,
        )

        review_id = str(uuid.uuid4())
        submitted_at = datetime.now(timezone.utc)
        target_uid = owner_user_id or actor.user_id
        target_email = owner_email or actor.email
        review_status = _compute_status(len(redaction_summaries), risk_score, analysis.findings)

        review_doc = ReviewDocument(
            review_id=review_id,
            user_id=target_uid,
            submitted_by=target_email,
            submitted_at=submitted_at,
            status=review_status,
            filename=safe_filename,
            language=effective_language,
            original_line_count=original_line_count,
            sanitized_code=sanitized_code,
            secured_prompt="",
            redactions=[r.model_dump() for r in redaction_summaries],
            risk_score=risk_score,
            is_safe_prompt=is_safe_prompt,
            flags=flags,
            rules_applied_count=len(prompt_rules),
            session_id=session_id,
            pruning_summary=pruning_summary,
            dependency_audit=dep_summary,
            sast_summary=sast_summary,
            test_audit_summary=test_summary,
            intent_audit_summary=intent_summary,
            contract_drift_summary=drift_summary,
            architecture_lint_summary=arch_summary,
            analysis=analysis.model_dump(),
        )

        # 6. Persist via storage-privacy (DEGRADE gracefully if unavailable)
        persisted = False
        storage_client = registry.get("storage-privacy")
        if storage_client is not None:
            try:
                save_resp = await storage_client.post_json(
                    "/internal/v1/storage/reviews",
                    review_doc.model_dump(mode="json"),
                    request_id=req_id,
                )
                persisted = save_resp.status_code == 201
                if not persisted:
                    degraded.append("storage-privacy")
            except (ServiceCallError, Exception) as exc:
                logger.warning("Storage persist unavailable (%s); returning", type(exc).__name__)
                degraded.append("storage-privacy")
        else:
            degraded.append("storage-privacy")

        # 7. Emit telemetry event via analytics-rules (FAIL OPEN only if persisted)
        if persisted and analytics_client is not None:
            try:
                await analytics_client.post_json(
                    "/internal/v1/analytics/events",
                    {
                        "review_id": review_id,
                        "user_id": target_uid,
                        "user_email": target_email,
                        "filename": safe_filename,
                        "language": effective_language,
                        "original_line_count": original_line_count,
                        "sanitized_secrets_count": len(redaction_summaries),
                        "prompt_risk_score": risk_score,
                        "overall_score": analysis.overall_score,
                        "total_findings": len(analysis.findings),
                        "findings_critical": sum(
                            1 for f in analysis.findings if f.severity == FindingSeverity.CRITICAL
                        ),
                        "findings_high": sum(
                            1 for f in analysis.findings if f.severity == FindingSeverity.HIGH
                        ),
                        "findings_medium": sum(
                            1 for f in analysis.findings if f.severity == FindingSeverity.MEDIUM
                        ),
                        "findings_low": sum(
                            1 for f in analysis.findings if f.severity == FindingSeverity.LOW
                        ),
                        "findings_info": sum(
                            1 for f in analysis.findings if f.severity == FindingSeverity.INFO
                        ),
                        "model_used": analysis.model_used,
                        "evaluation_latency_ms": analysis.evaluation_latency_ms,
                        "rules_applied_count": len(prompt_rules),
                        "matched_rule_ids": sorted(
                            {f.rule_id.strip().upper() for f in analysis.findings if f.rule_id}
                        ),
                        "review_status": review_status,
                    },
                    request_id=req_id,
                )
            except (ServiceCallError, Exception) as exc:
                logger.warning("Telemetry emit failed (%s); ignoring", type(exc).__name__)
                if "analytics-rules" not in degraded:
                    degraded.append("analytics-rules")

        response.headers["X-Review-Persisted"] = "true" if persisted else "false"
        if degraded:
            response.headers["X-Degraded-Services"] = ",".join(degraded)

        return ReviewSubmissionResponse(
            review_id=review_id,
            status=review_status,
            original_line_count=original_line_count,
            redactions_count=len(redaction_summaries),
            redactions=redaction_summaries,
            risk_score=risk_score,
            is_safe_prompt=is_safe_prompt,
            flags=flags,
            submitted_by=target_email,
            submitted_at=submitted_at,
            filename=safe_filename,
            language=effective_language,
            detected_language_confidence=detected_confidence,
            detected_by=detected_by,
            rules_applied_count=len(prompt_rules),
            pruning_summary=pruning_summary,
            dependency_audit=dep_summary,
            sast_summary=sast_summary,
            test_audit_summary=test_summary,
            intent_audit_summary=intent_summary,
            contract_drift_summary=drift_summary,
            architecture_lint_summary=arch_summary,
            analysis=analysis,
        )

    @router.post(
        "/review/submit",
        response_model=ReviewSubmissionResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_api_rate_limit)],
    )
    async def submit_review(
        request: Request,
        response: Response,
        submission: ReviewSubmissionRequest,
        user: AuthenticatedUser = Depends(get_current_user),
        engine: BaseReviewEngine = Depends(get_review_engine),
    ) -> ReviewSubmissionResponse:
        return await _orchestrate_review(request, response, submission, user, engine)

    @router.post(
        "/sessions/{session_id}/revise",
        dependencies=[Depends(check_api_rate_limit)],
    )
    async def revise_session(
        session_id: str,
        request: Request,
        response: Response,
        rev_req: SessionReviseMicroRequest,
        user: AuthenticatedUser = Depends(get_current_user),
        engine: BaseReviewEngine = Depends(get_review_engine),
    ) -> Dict[str, Any]:
        validate_firestore_doc_id(session_id, "session_id")
        storage_client = registry.get("storage-privacy")
        if storage_client is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Storage service unavailable",
            )
        req_id = getattr(request.state, "request_id", None)
        try:
            sess_resp = await storage_client.get_json(
                f"/internal/v1/storage/sessions/{session_id}",
                request_id=req_id,
            )
        except ServiceCallError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Storage service unavailable ({type(exc).__name__})",
            ) from exc
        if sess_resp.status_code == 404:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
        if sess_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to fetch session",
            )
        session_data = sess_resp.json()
        if not user.is_reviewer_or_above and session_data.get("user_id") != user.user_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access forbidden")

        review_res = await _orchestrate_review(
            request,
            response,
            ReviewSubmissionRequest(
                code=rev_req.code,
                language=session_data.get("language", "python"),
                filename=rev_req.filename,
                context=rev_req.context,
                min_severity=rev_req.min_severity,
                model=rev_req.model,
            ),
            user,
            engine,
            owner_user_id=session_data["user_id"],
            owner_email=session_data["email"],
            session_id=session_id,
        )
        doc_payload = {
            "review_id": review_res.review_id,
            "user_id": session_data["user_id"],
            "submitted_by": session_data["email"],
            "submitted_at": review_res.submitted_at.isoformat(),
            "status": review_res.status,
            "filename": review_res.filename,
            "language": review_res.language,
            "original_line_count": review_res.original_line_count,
            "sanitized_code": "",
            "session_id": session_id,
            "analysis": review_res.analysis.model_dump() if review_res.analysis else None,
        }
        upd_resp = await storage_client.post_json(
            f"/internal/v1/storage/sessions/{session_id}/revisions",
            {
                "review": doc_payload,
                "summary": (review_res.analysis.summary if review_res.analysis else "")[:500],
            },
            request_id=req_id,
        )
        if upd_resp.status_code == 409:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=upd_resp.json().get("detail", "Session revision conflict"),
            )
        if upd_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to attach revision to session",
            )
        return upd_resp.json()

    return router


def create_app(
    *,
    registry: Optional[ServiceRegistry] = None,
    review_engine: Optional[BaseReviewEngine] = None,
) -> FastAPI:
    reg = registry or ServiceRegistry()
    svc_app = create_service_app(
        "review-orchestrator",
        title="Code Sarathi — Review Orchestrator Microservice",
        routers=[(_build_orchestrator_router(reg), "")],
        registry=reg,
    )
    svc_app.dependency_overrides[get_current_user] = require_internal_or_iap_user
    if review_engine is not None:
        svc_app.dependency_overrides[get_review_engine] = lambda: review_engine
    return svc_app


app = create_app()
