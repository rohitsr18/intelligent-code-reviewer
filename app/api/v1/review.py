import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status

from app.analytics.service import HistoricalLearningService, get_historical_learning_service
from app.api.v1.models import (
    SUPPORTED_LANGUAGES,
    ArchLintRequest,
    ArchLintResponse,
    AutoResolveRequest,
    AutoResolveResponse,
    BlastRadiusRequest,
    BlastRadiusResponse,
    ContractDriftRequest,
    ContractDriftResponse,
    DependencyAuditRequest,
    DependencyAuditResponse,
    IntentSweepRequest,
    IntentSweepResponse,
    LanguageDetectRequest,
    LanguageDetectResponse,
    MCPScanRequest,
    MCPScanResponse,
    PacketCompressRequest,
    PacketCompressResponse,
    RedactionSummary,
    ReviewDetailResponse,
    ReviewSubmissionRequest,
    ReviewSubmissionResponse,
    SASTScanRequest,
    SASTScanResponse,
    SlopDetectRequest,
    SlopDetectResponse,
    TestAuditRequest,
    TestAuditResponse,
    validate_firestore_doc_id,
)
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.config import get_settings
from app.core.pricing import build_plan_info
from app.core.rate_limiter import check_api_rate_limit
from app.reviewer.arch_linter import RepoArchitecturalLinter
from app.reviewer.batch_engine import BatchReviewEngine
from app.reviewer.blast_radius import BlastRadiusScorer
from app.reviewer.dependency_auditor import DependencyAuditor
from app.reviewer.diff_pruner import DiffPruner
from app.reviewer.diff_utils import is_unified_diff
from app.reviewer.engine import BaseReviewEngine, canonicalize_review_result, get_review_engine
from app.reviewer.evidence_gate import (
    EvidenceGate,
    build_quiet_digest,
    compute_resolved_findings,
)
from app.reviewer.intent_sweeper import IntentArtifactSweeper
from app.reviewer.language_detector import LanguageDetector
from app.reviewer.mcp_scanner import MCPAgentSecurityScanner
from app.reviewer.model_registry import (
    build_public_model_catalog,
    check_model_availability,
    detect_author_model_family,
    get_model_spec,
    resolve_author_family,
    select_inverted_model,
)
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter
from app.reviewer.packet_compressor import ReviewPacketCompressor
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.schema_drift_detector import SchemaContractDriftDetector
from app.reviewer.slop_detector import AISlopDetector
from app.reviewer.test_auditor import TestHealthAuditor
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer
from app.storage.models import ReviewDocument
from app.storage.service import StorageService, get_storage_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/review", tags=["Review"])


def _count_lines(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def enforce_code_payload_limits(code: str) -> None:
    settings = get_settings()
    code_bytes = len(code.encode("utf-8"))
    if code_bytes > settings.max_code_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Code payload ({code_bytes} bytes) exceeds limit of {settings.max_code_size_bytes} bytes",
        )
    code_lines = _count_lines(code)
    if code_lines > settings.max_code_lines:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Code length ({code_lines} lines) exceeds limit of {settings.max_code_lines} lines",
        )


def get_sanitizer() -> CodeSanitizer:
    settings = get_settings()
    return CodeSanitizer(
        entropy_threshold=settings.entropy_threshold,
        scan_secrets=settings.secret_scanning_enabled,
        scan_pii=settings.pii_redaction_enabled,
    )


def get_prompt_guard() -> PromptGuard:
    return PromptGuard()


@router.get(
    "/models",
    summary="List supported flagship and fallback LLM models across Gemini, GPT, and Claude",
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_review_models(
    user: AuthenticatedUser = Depends(get_current_user),
) -> Dict[str, Any]:
    """Returns safe public model catalog and provider availability without exposing secrets."""
    del user
    return build_public_model_catalog(get_settings())


@router.get(
    "/plan-info",
    summary="Return flat-pricing, BYOK, and VPC self-hosted deployment metadata (no secrets)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def get_plan_info(
    user: AuthenticatedUser = Depends(get_current_user),
) -> Dict[str, Any]:
    del user
    return build_plan_info(get_settings())


@router.post(
    "/submit",
    response_model=ReviewSubmissionResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def submit_code_for_review(
    submission: ReviewSubmissionRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
    guard: PromptGuard = Depends(get_prompt_guard),
    engine: BaseReviewEngine = Depends(get_review_engine),
    learning_service: HistoricalLearningService = Depends(get_historical_learning_service),
    storage_service: StorageService = Depends(get_storage_service),
) -> ReviewSubmissionResponse:
    # Optional commercial subscription gate (enable via SUBSCRIPTION_ENFORCEMENT_ENABLED=true)
    if get_settings().subscription_enforcement_enabled:
        from app.admin.models import SubscriptionStatus
        from app.admin.store import get_admin_store

        now_utc = datetime.now(timezone.utc)
        has_active_sub = any(
            s.owner_user_id == user.user_id
            and (
                s.status == SubscriptionStatus.ACTIVE
                or (
                    s.status == SubscriptionStatus.TRIALING
                    and s.trial_days > 0
                    and (s.trial_ends_at is None or s.trial_ends_at > now_utc)
                )
            )
            for s in get_admin_store().list_subscriptions()
        )
        if not has_active_sub:
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail="An active subscription is required to use the Code Reviewer.",
            )

    # Payload size and line limit checks
    enforce_code_payload_limits(submission.code)

    # Fail closed if the user explicitly requested an unavailable external provider
    effective_model = submission.model
    model_inversion_info = None
    if submission.model_inversion:
        author_family = resolve_author_family(
            submission.author_model
        ) or detect_author_model_family(
            code=submission.code,
            context=submission.context or "",
            filename=submission.filename or "",
        )
        model_inversion_info = select_inverted_model(
            author_family=author_family,
            settings=get_settings(),
            requested_model=submission.model,
        )
        effective_model = model_inversion_info["selected_model"]
    elif submission.model:
        req_spec = get_model_spec(submission.model)
        if req_spec is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported model '{submission.model}'",
            )
        available, reason = check_model_availability(req_spec, get_settings())
        if not available:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=reason or f"Model '{req_spec.id}' is currently unavailable",
            )
    original_line_count = _count_lines(submission.code)

    # 0. Intelligent Diff Pruning & Token Optimization
    pruner = DiffPruner()
    prune_res = pruner.prune_diff(submission.code)
    all_files_pruned = prune_res.pruned_files_count > 0 and not prune_res.clean_diff.strip()
    code_to_review = (
        ""
        if all_files_pruned
        else (prune_res.clean_diff if prune_res.pruned_files_count > 0 else submission.code)
    )

    sanitized_warnings = [
        sanitizer.sanitize_metadata(w) or "Suspicious registry URL detected"
        for w in prune_res.supply_chain_warnings
    ]
    sanitized_pruned_files = []
    for p in prune_res.pruned_files:
        pd = p.model_dump()
        if pd.get("filename"):
            pd["filename"] = sanitizer.sanitize_metadata(pd["filename"]) or pd["filename"]
        sanitized_pruned_files.append(pd)

    pruning_summary = (
        {
            "pruned_files_count": prune_res.pruned_files_count,
            "reviewed_files_count": prune_res.reviewed_files_count,
            "tokens_saved_estimate": prune_res.estimated_tokens_saved,
            "reduction_percentage": prune_res.reduction_percentage,
            "supply_chain_warnings": sanitized_warnings,
            "pruned_files": sanitized_pruned_files,
        }
        if prune_res.pruned_files_count > 0
        else None
    )

    # 1. Automatic Language Detection from extension or code syntax
    detector = LanguageDetector()
    detect_res = detector.detect(code_to_review, filename=submission.filename)
    effective_language = (
        detect_res.detected_language
        if submission.language in ("auto", "", None)
        else submission.language
    )

    # 2. Scrub credentials and PII from code AND metadata before static/LLM/storage exposure
    full_san_res = sanitizer.sanitize(submission.code)
    if prune_res.pruned_files_count > 0:
        sanitization_result = sanitizer.sanitize(code_to_review)
        full_sanitized_code = full_san_res.sanitized_code
        all_redactions = list(full_san_res.redactions)
    else:
        sanitization_result = full_san_res
        full_sanitized_code = full_san_res.sanitized_code
        all_redactions = list(sanitization_result.redactions)
    context_san = sanitizer.sanitize(submission.context) if submission.context else None
    filename_san = sanitizer.sanitize(submission.filename) if submission.filename else None
    safe_context = context_san.sanitized_code if context_san else None
    safe_filename = filename_san.sanitized_code if filename_san else None
    if context_san and context_san.redactions:
        all_redactions.extend(
            r.model_copy(update={"line_number": None}) for r in context_san.redactions
        )
    if filename_san and filename_san.redactions:
        all_redactions.extend(
            r.model_copy(update={"line_number": None}) for r in filename_san.redactions
        )

    # 3. Guard against prompt injection and isolate boundaries (code, context, and filename)
    guard_result = guard.inspect_and_wrap(
        code=sanitization_result.sanitized_code,
        language=effective_language,
        context=safe_context or "",
    )
    if safe_filename:
        fn_guard = guard.inspect_and_wrap(code=safe_filename, language="text")
        if not fn_guard.is_safe or fn_guard.flags:
            merged_flags = list(dict.fromkeys(list(guard_result.flags) + list(fn_guard.flags)))
            merged_risk = max(guard_result.risk_score, fn_guard.risk_score)
            guard_result = guard_result.model_copy(
                update={
                    "flags": merged_flags,
                    "risk_score": merged_risk,
                    "is_safe": (guard_result.is_safe and fn_guard.is_safe),
                }
            )

    review_id = str(uuid.uuid4())
    submitted_at = datetime.now(timezone.utc)

    # Determine status flag
    if not guard_result.is_safe:
        review_status = "flagged_risk"
    elif all_redactions:
        review_status = "sanitized"
    else:
        review_status = "accepted"

    redaction_summaries = [
        RedactionSummary(
            secret_type=r.secret_type,
            redaction_token=r.redaction_token,
            line_number=r.line_number,
        )
        for r in all_redactions
    ]

    # 4. Retrieve matching team rules from BigQuery historical engine
    active_rules = await learning_service.get_enrichment_rules(language=effective_language)
    prompt_rules = learning_service.format_rules_for_prompt(active_rules)

    # 4.5 Dependency & License Auditing (sanitized input only)
    dep_auditor = DependencyAuditor()
    dep_audit_res = dep_auditor.audit_dependencies(
        code_or_diff=full_sanitized_code,
        filename=safe_filename,
    )
    dep_findings = dep_audit_res.to_review_findings()

    # 4.6 AST-based Static Application Security Testing (SAST) Scanner (sanitized input only)
    sast_scanner = SASTScanner()
    sast_res = sast_scanner.scan(
        code=sanitization_result.sanitized_code,
        language=effective_language,
        filename=safe_filename,
    )
    sast_findings = sast_res.to_review_findings()

    # 4.7 Test Health, Flakiness, and Coverage Auditor (sanitized input only)
    test_auditor = TestHealthAuditor()
    if is_unified_diff(full_sanitized_code):
        test_audit_res = test_auditor.audit_diff(full_sanitized_code)
    else:
        test_audit_res = test_auditor.audit_code(
            code=sanitization_result.sanitized_code,
            filename=safe_filename,
            language=effective_language,
        )
    test_findings = test_audit_res.to_review_findings()

    # 4.8 PR Intent Verification & Leftover Artifact Sweeper (sanitized input only)
    intent_sweeper = IntentArtifactSweeper()
    intent_report = intent_sweeper.verify_intent(
        code_or_diff=sanitization_result.sanitized_code,
        context=guard_result.sanitized_context or safe_context,
        filename=safe_filename,
        language=effective_language,
    )
    intent_findings = intent_report.to_review_findings()

    # 4.9 Schema & API Contract Drift Detector (sanitized input only)
    drift_detector = SchemaContractDriftDetector()
    drift_res = drift_detector.detect_drift(
        code_or_diff=full_sanitized_code,
        filename=safe_filename,
        language=effective_language,
    )
    drift_findings = drift_res.to_review_findings()

    # 4.10 Repo Architectural Context & Clean Architecture Linter (sanitized input only)
    arch_linter = RepoArchitecturalLinter()
    arch_res = arch_linter.lint(
        code_or_diff=full_sanitized_code,
        filename=safe_filename,
        language=effective_language,
    )
    arch_findings = arch_res.to_review_findings()

    # 5. Analyze code with AI review engine enriched with team rules
    # Optional Tier-1 deterministic gate & token-compressed Review Packet (post-DLP only)
    packet_summary = None
    llm_code_input = sanitization_result.sanitized_code
    llm_prompt_input = guard_result.secured_prompt
    tier1_skip_llm = False
    if submission.tier1_only or submission.compress_context:
        has_sec_or_high = bool(
            (sast_res.critical_count or sast_res.high_count)
            or dep_audit_res.vulnerable_packages_count
            or drift_res.has_breaking_changes
            or sanitized_warnings
        )
        pkt = ReviewPacketCompressor().compress(
            sanitization_result.sanitized_code,
            language=effective_language,
            filename=safe_filename,
            tier1_only=submission.tier1_only,
            has_security_or_high_findings=has_sec_or_high,
        )
        packet_summary = pkt.model_dump(exclude={"compressed_packet"})
        tier1_skip_llm = pkt.tier1_skipped_llm
        if submission.compress_context and not tier1_skip_llm:
            llm_code_input = pkt.compressed_packet
            llm_prompt_input = guard.inspect_and_wrap(
                code=pkt.compressed_packet,
                language=effective_language,
                context=guard_result.sanitized_context or safe_context or "",
            ).secured_prompt

    # Block LLM execution on high-risk prompt injection (>= 0.9); warn on 0.7–0.89.
    guard_warning_findings: List[ReviewFinding] = []
    if guard_result.risk_score >= 0.9:
        guard_warning_findings.append(
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.HIGH,
                title="AI Review Blocked by Prompt-Injection Guard",
                description=(
                    "High-risk prompt injection or invisible control characters were detected "
                    f"(risk_score={guard_result.risk_score}, flags={', '.join(guard_result.flags) or 'HIGH_RISK'}). "
                    "LLM review was skipped; deterministic static analyzers still executed."
                ),
                rule_id="PROMPT-GUARD-001",
            )
        )
        analysis = ReviewAnalysisResult(
            overall_score=60,
            summary="AI review skipped due to high-risk prompt injection detection; static analysis completed.",
            verdict="REQUEST_CHANGES",
            category_scores={"security": 50},
            findings=list(guard_warning_findings),
            model_used="prompt-guard-blocked",
            total_files_reviewed=0,
            fast_path_files_count=prune_res.pruned_files_count,
        )
    elif tier1_skip_llm:
        analysis = ReviewAnalysisResult(
            overall_score=92,
            summary=(
                (packet_summary or {}).get("skip_reason")
                or "Completed Tier-1 deterministic checks at zero LLM token cost."
            ),
            verdict="COMMENT",
            category_scores={"security": 95, "bugs": 95},
            findings=[],
            model_used="tier1-deterministic-engine",
            total_files_reviewed=0 if all_files_pruned else 1,
            fast_path_files_count=prune_res.pruned_files_count,
        )
    elif all_files_pruned:
        sc_findings = [
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.HIGH,
                title="Suspicious Lockfile Registry URL",
                description=warn,
                rule_id="SUPPLY-CHAIN-001",
            )
            for warn in sanitized_warnings
        ]
        analysis = ReviewAnalysisResult(
            overall_score=65 if sc_findings else 100,
            summary=(
                "All submitted files were excluded as generated/lockfile/asset files; "
                f"{len(sc_findings)} supply-chain warning(s) flagged."
            ),
            verdict="REQUEST_CHANGES" if sc_findings else "APPROVE",
            category_scores={"security": 65 if sc_findings else 100},
            findings=sc_findings,
            model_used="diff-pruner-fast-path",
            total_files_reviewed=0,
            fast_path_files_count=prune_res.pruned_files_count,
        )
    elif is_unified_diff(llm_code_input):
        if not guard_result.is_safe:
            guard_warning_findings.append(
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
        batch_engine = BatchReviewEngine(engine=engine)
        analysis = await batch_engine.analyze_diff_parallel(
            raw_diff=llm_code_input,
            rules=prompt_rules,
            min_severity=submission.min_severity,
            skip_pruning=True,
            context=guard_result.sanitized_context or safe_context,
            model=effective_model,
        )
    else:
        if not guard_result.is_safe:
            guard_warning_findings.append(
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
            code=llm_prompt_input,
            language=effective_language,
            filename=safe_filename,
            context=guard_result.sanitized_context or safe_context,
            rules=prompt_rules,
            min_severity=submission.min_severity,
            model=effective_model,
        )

    # Always preserve supply-chain warnings from pruned lockfiles on mixed PR diffs
    if sanitized_warnings and analysis and not all_files_pruned:
        sc_mixed = [
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.HIGH,
                title="Suspicious Lockfile Registry URL",
                description=warn,
                rule_id="SUPPLY-CHAIN-001",
            )
            for warn in sanitized_warnings
        ]
        analysis.findings = sc_mixed + analysis.findings

    if guard_warning_findings and analysis and guard_result.risk_score < 0.9:
        analysis.findings = guard_warning_findings + analysis.findings

    include_medium_penalty = (submission.min_severity or "low") in ("info", "low", "medium")

    # Inject dependency audit findings & calibrate security score
    if dep_findings and analysis:
        analysis.findings = dep_findings + analysis.findings
        if dep_audit_res.vulnerable_packages_count > 0:
            analysis.category_scores["security"] = max(
                20,
                analysis.category_scores.get("security", 90)
                - (dep_audit_res.vulnerable_packages_count * 25),
            )
            analysis.overall_score = max(
                25, analysis.overall_score - (dep_audit_res.vulnerable_packages_count * 15)
            )

    # Inject SAST static vulnerabilities & calibrate security score
    if sast_findings and analysis:
        analysis.findings = sast_findings + analysis.findings
        sec_penalty = (
            (sast_res.critical_count * 30)
            + (sast_res.high_count * 15)
            + ((sast_res.medium_count * 5) if include_medium_penalty else 0)
        )
        if sec_penalty > 0:
            analysis.category_scores["security"] = max(
                10, analysis.category_scores.get("security", 95) - sec_penalty
            )
            analysis.overall_score = max(20, analysis.overall_score - int(sec_penalty * 0.6))

    # Inject test health and flakiness findings
    if test_findings and analysis:
        analysis.findings = analysis.findings + test_findings

    # Inject intent verification and artifact sweep findings
    if intent_findings and analysis:
        analysis.findings = analysis.findings + intent_findings

    # Inject schema and contract drift findings
    if drift_findings and analysis:
        analysis.findings = analysis.findings + drift_findings
        if drift_res.has_breaking_changes:
            penalty = drift_res.breaking_changes_count * 20
            analysis.category_scores["architecture"] = max(
                15, analysis.category_scores.get("architecture", 90) - penalty
            )
            analysis.overall_score = max(20, analysis.overall_score - int(penalty * 0.5))

    # Inject architectural lint findings
    if arch_findings and analysis:
        analysis.findings = arch_findings + analysis.findings
        if not arch_res.is_compliant:
            arch_penalty = (
                (arch_res.layer_violations_count * 20)
                + (arch_res.circular_deps_count * 25)
                + (arch_res.anti_patterns_count * 15)
            )
            analysis.category_scores["architecture"] = max(
                10, analysis.category_scores.get("architecture", 90) - arch_penalty
            )
            analysis.overall_score = max(20, analysis.overall_score - int(arch_penalty * 0.5))

    # 4.11 AI Slop & Hallucination Detection (zero LLM cost, sanitized input)
    slop_res = AISlopDetector().detect(
        full_sanitized_code, filename=safe_filename, language=effective_language
    )
    slop_summary = (
        slop_res.model_dump()
        if slop_res.total_findings > 0
        else {"slop_score": 100, "total_findings": 0}
    )
    if slop_res.findings and analysis:
        analysis.findings = analysis.findings + slop_res.to_review_findings()

    # 4.12 Blast-Radius & Merge Risk Scoring
    blast_res = BlastRadiusScorer().score(full_sanitized_code, filename=safe_filename)
    blast_radius_summary = blast_res.model_dump()

    # 4.13 MCP & Agentic Security Scanner
    mcp_res = MCPAgentSecurityScanner().scan(full_sanitized_code, filename=safe_filename)
    mcp_security_summary = mcp_res.model_dump()
    if mcp_res.findings and analysis:
        analysis.findings = mcp_res.to_review_findings() + analysis.findings
        mcp_penalty = (mcp_res.critical_count * 30) + (mcp_res.high_count * 15)
        if mcp_penalty > 0:
            analysis.category_scores["security"] = max(
                10, analysis.category_scores.get("security", 95) - mcp_penalty
            )
            analysis.overall_score = max(20, analysis.overall_score - int(mcp_penalty * 0.6))

    # Re-apply NoiseFilter & deterministic hard score caps / verdict calibration AFTER static findings merge
    evidence_gate_summary = None
    quiet_mode_digest = None
    resolved_findings: List[Dict[str, Any]] = []
    if analysis:
        if submission.evidence_gate:
            verified_findings, evidence_gate_summary = EvidenceGate().apply(
                list(analysis.findings),
                code=full_sanitized_code,
                filename=safe_filename,
            )
            analysis = analysis.model_copy(update={"findings": verified_findings})
        noise_filter = NoiseFilter()
        analysis = noise_filter.filter_and_consolidate(
            analysis, min_severity=submission.min_severity
        )
        if submission.quiet_mode:
            quiet_mode_digest = build_quiet_digest(list(analysis.style_nits or []))
        if submission.previous_findings is not None:
            resolved_res = compute_resolved_findings(
                submission.previous_findings,
                [f.model_dump() for f in analysis.findings],
            )
            resolved_findings = resolved_res["resolved_findings"]
        # Re-run verdict & cap calibration cleanly so Critical/High static findings always force REQUEST_CHANGES
        analysis = canonicalize_review_result(analysis)

    dep_summary = dep_audit_res.model_dump() if dep_audit_res.is_manifest else None
    sast_summary = (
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
    )

    test_audit_summary = (
        {
            "is_test_file": test_audit_res.is_test_file,
            "total_test_cases": test_audit_res.total_test_cases,
            "impacted_test_files": test_audit_res.impacted_test_files,
            "has_missing_coverage": test_audit_res.has_missing_coverage,
            "findings": [f.model_dump() for f in test_audit_res.findings],
        }
        if (test_audit_res.is_test_file or test_audit_res.findings)
        else None
    )

    intent_audit_summary = (
        {
            "intent_alignment_score": intent_report.intent_alignment_score,
            "is_aligned": intent_report.is_aligned,
            "scope_drift_detected": intent_report.scope_drift_detected,
            "drift_reasons": intent_report.drift_reasons,
            "unintended_files": intent_report.unintended_files,
            "missing_stated_items": intent_report.missing_stated_items,
            "total_artifacts_count": intent_report.total_artifacts_count,
            "artifact_findings": [f.model_dump() for f in intent_report.artifact_findings],
        }
        if (intent_report.scope_drift_detected or intent_report.total_artifacts_count > 0)
        else None
    )

    contract_drift_summary = (
        {
            "has_breaking_changes": drift_res.has_breaking_changes,
            "breaking_changes_count": drift_res.breaking_changes_count,
            "warnings_count": drift_res.warnings_count,
            "drift_score": drift_res.drift_score,
            "findings": [f.model_dump() for f in drift_res.findings],
        }
        if (drift_res.has_breaking_changes or drift_res.findings)
        else None
    )

    architecture_lint_summary = (
        {
            "overall_arch_score": arch_res.overall_arch_score,
            "is_compliant": arch_res.is_compliant,
            "layer_violations_count": arch_res.layer_violations_count,
            "circular_deps_count": arch_res.circular_deps_count,
            "anti_patterns_count": arch_res.anti_patterns_count,
            "findings": [f.model_dump() for f in arch_res.findings],
        }
        if (not arch_res.is_compliant or arch_res.findings)
        else None
    )

    # 6. Persist Firestore BEFORE BigQuery to prevent orphan telemetry on failed writes
    review_doc = ReviewDocument(
        review_id=review_id,
        user_id=user.user_id,
        submitted_by=user.email,
        submitted_at=submitted_at,
        status=review_status,
        filename=safe_filename,
        language=effective_language,
        original_line_count=original_line_count,
        sanitized_code=sanitization_result.sanitized_code,
        secured_prompt="",
        redactions=[r.model_dump() for r in redaction_summaries],
        risk_score=guard_result.risk_score,
        is_safe_prompt=guard_result.is_safe,
        flags=guard_result.flags,
        rules_applied_count=len(prompt_rules),
        pruning_summary=pruning_summary,
        dependency_audit=dep_summary,
        sast_summary=sast_summary,
        test_audit_summary=test_audit_summary,
        intent_audit_summary=intent_audit_summary,
        contract_drift_summary=contract_drift_summary,
        architecture_lint_summary=architecture_lint_summary,
        analysis=analysis.model_dump() if analysis else None,
    )

    saved_ok = await storage_service.save_review(review_doc)
    if not saved_ok:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Failed to persist review submission",
        )

    # 7. Record analytical telemetry in BigQuery only after Firestore succeeds
    await learning_service.record_review_event(
        review_id=review_id,
        user_id=user.user_id,
        user_email=user.email,
        language=effective_language,
        filename=safe_filename,
        original_line_count=original_line_count,
        sanitized_secrets_count=len(redaction_summaries),
        prompt_risk_score=guard_result.risk_score,
        review_status=review_status,
        analysis=analysis,
        rules_applied_count=len(prompt_rules),
    )

    return ReviewSubmissionResponse(
        review_id=review_id,
        status=review_status,
        original_line_count=original_line_count,
        redactions_count=len(redaction_summaries),
        redactions=redaction_summaries,
        risk_score=guard_result.risk_score,
        is_safe_prompt=guard_result.is_safe,
        flags=guard_result.flags,
        submitted_by=user.email,
        submitted_at=submitted_at,
        filename=safe_filename,
        language=effective_language,
        detected_language_confidence=detect_res.confidence,
        detected_by=detect_res.detected_by,
        rules_applied_count=len(prompt_rules),
        pruning_summary=pruning_summary,
        dependency_audit=dep_summary,
        sast_summary=sast_summary,
        test_audit_summary=test_audit_summary,
        intent_audit_summary=intent_audit_summary,
        contract_drift_summary=contract_drift_summary,
        architecture_lint_summary=architecture_lint_summary,
        model_inversion_info=model_inversion_info,
        packet_summary=packet_summary,
        evidence_gate_summary=evidence_gate_summary,
        quiet_mode_digest=quiet_mode_digest,
        resolved_findings=resolved_findings,
        slop_summary=slop_summary,
        blast_radius_summary=blast_radius_summary,
        mcp_security_summary=mcp_security_summary,
        analysis=analysis,
    )


@router.post(
    "/detect-slop",
    response_model=SlopDetectResponse,
    summary="Detect AI slop: dead code, wrappers, duplication, hallucinated APIs, untested branches",
    dependencies=[Depends(check_api_rate_limit)],
)
async def detect_slop_endpoint(
    req: SlopDetectRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> SlopDetectResponse:
    del user
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename) if req.filename else None
    res = AISlopDetector().detect(safe_code, filename=safe_filename, language=req.language)
    return SlopDetectResponse(**res.model_dump())


@router.post(
    "/blast-radius",
    response_model=BlastRadiusResponse,
    summary="Compute blast-radius merge risk score and reviewer routing recommendation",
    dependencies=[Depends(check_api_rate_limit)],
)
async def blast_radius_endpoint(
    req: BlastRadiusRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> BlastRadiusResponse:
    del user
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename) if req.filename else None
    res = BlastRadiusScorer().score(
        safe_code,
        filename=safe_filename,
        churn_counts=req.churn_counts,
        repo_imports=req.repo_imports,
    )
    return BlastRadiusResponse(**res.model_dump())


@router.post(
    "/scan-mcp",
    response_model=MCPScanResponse,
    summary="Scan MCP servers and agentic tools for prompt-injection, scope, and auth/IAP risks",
    dependencies=[Depends(check_api_rate_limit)],
)
async def scan_mcp_endpoint(
    req: MCPScanRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> MCPScanResponse:
    del user
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename) if req.filename else None
    res = MCPAgentSecurityScanner().scan(safe_code, filename=safe_filename)
    return MCPScanResponse(**res.model_dump())


@router.post(
    "/auto-resolve",
    response_model=AutoResolveResponse,
    summary="Compute auto-resolved findings between a previous and current review snapshot",
    dependencies=[Depends(check_api_rate_limit)],
)
async def auto_resolve_endpoint(
    req: AutoResolveRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> AutoResolveResponse:
    del user
    return AutoResolveResponse(
        **compute_resolved_findings(req.previous_findings, req.current_findings)
    )


@router.post(
    "/compress-packet",
    response_model=PacketCompressResponse,
    summary="Build a DLP-scrubbed, token-compressed Review Packet (zero LLM cost)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def compress_review_packet_endpoint(
    req: PacketCompressRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> PacketCompressResponse:
    del user
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename) if req.filename else None
    pkt = ReviewPacketCompressor().compress(
        safe_code,
        language=req.language,
        filename=safe_filename,
        tier1_only=req.tier1_only,
    )
    return PacketCompressResponse(**pkt.model_dump())


@router.post(
    "/audit-dependencies",
    response_model=DependencyAuditResponse,
    summary="Audit package manifest dependencies for CVEs and copyleft license risks",
    dependencies=[Depends(check_api_rate_limit)],
)
async def audit_dependencies_endpoint(
    req: DependencyAuditRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> DependencyAuditResponse:
    enforce_code_payload_limits(req.manifest_content)
    safe_content = sanitizer.sanitize(req.manifest_content).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    auditor = DependencyAuditor()
    res = auditor.audit_dependencies(safe_content, filename=safe_filename)
    return DependencyAuditResponse(
        manifest_type=res.manifest_type,
        is_manifest=res.is_manifest,
        total_dependencies_scanned=res.total_dependencies_scanned,
        vulnerable_packages_count=res.vulnerable_packages_count,
        license_violations_count=res.license_violations_count,
        dependencies=[d.model_dump() for d in res.dependencies],
        findings=[f.model_dump() for f in res.findings],
    )


@router.post(
    "/scan-sast",
    response_model=SASTScanResponse,
    summary="Perform AST and static application security testing (SAST) on code",
    dependencies=[Depends(check_api_rate_limit)],
)
async def scan_sast_endpoint(
    req: SASTScanRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> SASTScanResponse:
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    scanner = SASTScanner()
    res = scanner.scan(code=safe_code, language=req.language, filename=safe_filename)
    return SASTScanResponse(
        language=res.language,
        total_findings=res.total_findings,
        critical_count=res.critical_count,
        high_count=res.high_count,
        medium_count=res.medium_count,
        low_count=res.low_count,
        findings=[f.model_dump() for f in res.findings],
    )


@router.post(
    "/audit-tests",
    response_model=TestAuditResponse,
    summary="Audit test suite health, flakiness, tautologies, and coverage impact",
    dependencies=[Depends(check_api_rate_limit)],
)
async def audit_tests_endpoint(
    req: TestAuditRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> TestAuditResponse:
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    auditor = TestHealthAuditor()
    if is_unified_diff(safe_code):
        res = auditor.audit_diff(safe_code)
    else:
        res = auditor.audit_code(code=safe_code, filename=safe_filename, language=req.language)
    return TestAuditResponse(
        is_test_file=res.is_test_file,
        total_test_cases=res.total_test_cases,
        impacted_test_files=res.impacted_test_files,
        has_missing_coverage=res.has_missing_coverage,
        findings=[f.model_dump() for f in res.findings],
    )


@router.post(
    "/sweep-artifacts",
    response_model=IntentSweepResponse,
    summary="Verify PR intent alignment and sweep for leftover debugging artifacts",
    dependencies=[Depends(check_api_rate_limit)],
)
async def sweep_artifacts_endpoint(
    req: IntentSweepRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> IntentSweepResponse:
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_context = sanitizer.sanitize_metadata(req.context)
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    sweeper = IntentArtifactSweeper()
    report = sweeper.verify_intent(
        code_or_diff=safe_code,
        context=safe_context,
        filename=safe_filename,
        language=req.language,
    )
    return IntentSweepResponse(
        intent_alignment_score=report.intent_alignment_score,
        is_aligned=report.is_aligned,
        scope_drift_detected=report.scope_drift_detected,
        drift_reasons=report.drift_reasons,
        unintended_files=report.unintended_files,
        missing_stated_items=report.missing_stated_items,
        total_artifacts_count=report.total_artifacts_count,
        artifact_findings=[f.model_dump() for f in report.artifact_findings],
    )


@router.post(
    "/detect-contract-drift",
    response_model=ContractDriftResponse,
    summary="Detect backward-incompatible API contract and database schema migration drifts",
    dependencies=[Depends(check_api_rate_limit)],
)
async def detect_contract_drift_endpoint(
    req: ContractDriftRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> ContractDriftResponse:
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    detector = SchemaContractDriftDetector()
    report = detector.detect_drift(
        code_or_diff=safe_code,
        filename=safe_filename,
        language=req.language,
    )
    return ContractDriftResponse(
        has_breaking_changes=report.has_breaking_changes,
        breaking_changes_count=report.breaking_changes_count,
        warnings_count=report.warnings_count,
        drift_score=report.drift_score,
        findings=[f.model_dump() for f in report.findings],
    )


@router.post(
    "/lint-architecture",
    response_model=ArchLintResponse,
    summary="Lint code for clean architecture layer boundaries, circular imports, and anti-patterns",
    dependencies=[Depends(check_api_rate_limit)],
)
async def lint_architecture_endpoint(
    req: ArchLintRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> ArchLintResponse:
    enforce_code_payload_limits(req.code)
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    linter = RepoArchitecturalLinter()
    report = linter.lint(
        code_or_diff=safe_code,
        filename=safe_filename,
        language=req.language,
    )
    return ArchLintResponse(
        overall_arch_score=report.overall_arch_score,
        is_compliant=report.is_compliant,
        layer_violations_count=report.layer_violations_count,
        circular_deps_count=report.circular_deps_count,
        anti_patterns_count=report.anti_patterns_count,
        findings=[f.model_dump() for f in report.findings],
    )


@router.post(
    "/detect-language",
    response_model=LanguageDetectResponse,
    summary="Automatically detect programming language from code and filename",
    dependencies=[Depends(check_api_rate_limit)],
)
async def detect_language_endpoint(
    req: LanguageDetectRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    sanitizer: CodeSanitizer = Depends(get_sanitizer),
) -> LanguageDetectResponse:
    enforce_code_payload_limits(req.code)
    safe_filename = sanitizer.sanitize_metadata(req.filename)
    detector = LanguageDetector()
    res = detector.detect(req.code, filename=safe_filename)
    return LanguageDetectResponse(
        detected_language=res.detected_language,
        confidence=res.confidence,
        detected_by=res.detected_by,
        is_ambiguous=res.is_ambiguous,
        candidate_scores=res.candidate_scores,
        supported_languages=sorted(SUPPORTED_LANGUAGES - {"auto"}),
    )


@router.get(
    "/{review_id}",
    response_model=ReviewDetailResponse,
    dependencies=[Depends(check_api_rate_limit)],
)
async def get_review_submission(
    review_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    storage_service: StorageService = Depends(get_storage_service),
) -> ReviewDetailResponse:
    validate_firestore_doc_id(review_id, "review_id")
    doc = await storage_service.get_review(review_id)
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Review submission '{review_id}' not found",
        )

    if not user.is_reviewer_or_above and user.user_id != doc.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you can only view your own review submissions",
        )

    if user.user_id != doc.user_id:
        logger.info(
            "AUDIT cross_user_review_read actor=%s role=%s owner=%s review_id=%s",
            user.user_id,
            user.role.value,
            doc.user_id,
            review_id,
        )

    return ReviewDetailResponse(
        review_id=doc.review_id,
        status=doc.status,
        submitted_by=doc.submitted_by,
        submitted_at=doc.submitted_at,
        filename=doc.filename,
        language=doc.language,
        original_line_count=doc.original_line_count,
        redactions_count=len(doc.redactions),
        sanitized_code=doc.sanitized_code,
        risk_score=doc.risk_score,
        is_safe_prompt=doc.is_safe_prompt,
        flags=doc.flags,
        rules_applied_count=doc.rules_applied_count,
        feedback=doc.feedback.model_dump() if doc.feedback else None,
        session_id=doc.session_id,
        pruning_summary=doc.pruning_summary,
        dependency_audit=doc.dependency_audit,
        sast_summary=doc.sast_summary,
        test_audit_summary=doc.test_audit_summary,
        intent_audit_summary=doc.intent_audit_summary,
        contract_drift_summary=doc.contract_drift_summary,
        architecture_lint_summary=doc.architecture_lint_summary,
        analysis=(
            ReviewAnalysisResult.model_validate(doc.analysis)
            if isinstance(doc.analysis, dict)
            else doc.analysis
        ),
    )
