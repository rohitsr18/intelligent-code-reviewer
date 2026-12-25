"""Static Analysis Microservice — isolates untrusted AST, regex, lockfile, and diff parsing.

Zero database, LLM, or external network permissions. Each analyzer executes inside its own
fault-isolation boundary so one failure emits SYS-ANALYZER-ERR-001 without breaking peers.
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel, Field

from app.api.v1.models import (
    ArchLintRequest,
    ArchLintResponse,
    ContractDriftRequest,
    ContractDriftResponse,
    DependencyAuditRequest,
    DependencyAuditResponse,
    IntentSweepRequest,
    IntentSweepResponse,
    LanguageDetectRequest,
    LanguageDetectResponse,
    SASTScanRequest,
    SASTScanResponse,
    TestAuditRequest,
    TestAuditResponse,
)
from app.api.v1.review import SUPPORTED_LANGUAGES, enforce_code_payload_limits
from app.auth.models import AuthenticatedUser
from app.microservices import (
    create_service_app,
    require_internal_or_iap_user,
    verify_internal_request,
)
from app.reviewer.arch_linter import RepoArchitecturalLinter
from app.reviewer.dependency_auditor import DependencyAuditor
from app.reviewer.diff_pruner import DiffPruner
from app.reviewer.diff_utils import is_unified_diff
from app.reviewer.intent_sweeper import IntentArtifactSweeper
from app.reviewer.language_detector import LanguageDetector
from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.schema_drift_detector import SchemaContractDriftDetector
from app.reviewer.test_auditor import TestHealthAuditor
from app.security.sanitizer import get_cached_sanitizer

logger = logging.getLogger(__name__)


class AnalyzeAllRequest(BaseModel):
    code: str
    language: str = "auto"
    filename: Optional[str] = None
    context: Optional[str] = None


class AnalyzeAllResponse(BaseModel):
    effective_language: str
    detected_confidence: float
    detected_by: str
    clean_code: str
    pruning_summary: Optional[Dict[str, Any]] = None
    dependency_audit: Optional[Dict[str, Any]] = None
    sast_summary: Optional[Dict[str, Any]] = None
    test_audit_summary: Optional[Dict[str, Any]] = None
    intent_audit_summary: Optional[Dict[str, Any]] = None
    contract_drift_summary: Optional[Dict[str, Any]] = None
    architecture_lint_summary: Optional[Dict[str, Any]] = None
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)


def _analyzer_error_finding(analyzer_name: str, exc: Exception) -> Dict[str, Any]:
    return ReviewFinding(
        category=FindingCategory.BUG,
        severity=FindingSeverity.LOW,
        title=f"Static Analyzer Degraded: {analyzer_name}",
        description=f"Analyzer '{analyzer_name}' failed ({type(exc).__name__}); continuing safely.",
        suggested_fix="Retry review or inspect analyzer logs with the request ID.",
        rule_id="SYS-ANALYZER-ERR-001",
    ).model_dump()


def _run_all_sync(req: AnalyzeAllRequest) -> AnalyzeAllResponse:
    sanitizer = get_cached_sanitizer()
    safe_code = sanitizer.sanitize(req.code).sanitized_code
    safe_filename = sanitizer.sanitize_metadata(req.filename) if req.filename else None
    safe_context = sanitizer.sanitize_metadata(req.context) if req.context else None

    findings: List[Dict[str, Any]] = []
    errors: List[str] = []

    pruning_summary: Optional[Dict[str, Any]] = None
    clean_code = safe_code
    if is_unified_diff(safe_code):
        try:
            pruned = DiffPruner().prune_diff(safe_code)
            if pruned.clean_diff:
                clean_code = pruned.clean_diff
            pruning_summary = {
                "pruned_files_count": pruned.pruned_files_count,
                "reviewed_files_count": pruned.reviewed_files_count,
                "tokens_saved_estimate": pruned.estimated_tokens_saved,
                "reduction_percentage": pruned.reduction_percentage,
                "supply_chain_warnings": list(pruned.supply_chain_warnings),
            }
            for warn in pruned.supply_chain_warnings:
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        title="Lockfile Supply-Chain Warning",
                        description=str(warn),
                        suggested_fix="Verify registry URL, integrity checksum, and lockfile origin.",
                        rule_id="SUPPLY-CHAIN-001",
                    ).model_dump()
                )
        except Exception as exc:
            logger.warning("DiffPruner failed err=%s", type(exc).__name__)
            errors.append(f"diff_pruner:{type(exc).__name__}")
            findings.append(_analyzer_error_finding("diff_pruner", exc))

    detect_res = LanguageDetector().detect(clean_code, filename=safe_filename)
    eff_lang = (
        detect_res.detected_language
        if (not req.language or req.language == "auto")
        else req.language.lower()
    )

    dep_summary: Optional[Dict[str, Any]] = None
    try:
        dep_res = DependencyAuditor().audit_dependencies(safe_code, filename=safe_filename)
        if dep_res.is_manifest:
            dep_summary = {
                "manifest_type": dep_res.manifest_type,
                "is_manifest": dep_res.is_manifest,
                "total_dependencies_scanned": dep_res.total_dependencies_scanned,
                "vulnerable_packages_count": dep_res.vulnerable_packages_count,
                "license_violations_count": dep_res.license_violations_count,
                "dependencies": [d.model_dump() for d in dep_res.dependencies],
                "findings": [f.model_dump() for f in dep_res.findings],
            }
            findings.extend(rf.model_dump() for rf in dep_res.to_review_findings())
    except Exception as exc:
        errors.append(f"dependency_auditor:{type(exc).__name__}")
        findings.append(_analyzer_error_finding("dependency_auditor", exc))

    sast_summary: Optional[Dict[str, Any]] = None
    try:
        sast_res = SASTScanner().scan(code=clean_code, language=eff_lang, filename=safe_filename)
        sast_summary = {
            "language": sast_res.language,
            "total_findings": sast_res.total_findings,
            "critical_count": sast_res.critical_count,
            "high_count": sast_res.high_count,
            "medium_count": sast_res.medium_count,
            "low_count": sast_res.low_count,
            "findings": [f.model_dump() for f in sast_res.findings],
        }
        findings.extend(rf.model_dump() for rf in sast_res.to_review_findings())
    except Exception as exc:
        errors.append(f"sast_scanner:{type(exc).__name__}")
        findings.append(_analyzer_error_finding("sast_scanner", exc))

    test_summary: Optional[Dict[str, Any]] = None
    try:
        auditor = TestHealthAuditor()
        test_res = (
            auditor.audit_diff(clean_code)
            if is_unified_diff(clean_code)
            else auditor.audit_code(code=clean_code, filename=safe_filename, language=eff_lang)
        )
        if test_res.is_test_file or test_res.findings or test_res.has_missing_coverage:
            test_summary = {
                "is_test_file": test_res.is_test_file,
                "total_test_cases": test_res.total_test_cases,
                "impacted_test_files": test_res.impacted_test_files,
                "has_missing_coverage": test_res.has_missing_coverage,
                "findings": [f.model_dump() for f in test_res.findings],
            }
            findings.extend(rf.model_dump() for rf in test_res.to_review_findings())
    except Exception as exc:
        errors.append(f"test_auditor:{type(exc).__name__}")
        findings.append(_analyzer_error_finding("test_auditor", exc))

    intent_summary: Optional[Dict[str, Any]] = None
    try:
        intent_res = IntentArtifactSweeper().verify_intent(
            code_or_diff=clean_code,
            context=safe_context,
            filename=safe_filename,
            language=eff_lang,
        )
        if intent_res.total_artifacts_count or not intent_res.is_aligned:
            intent_summary = {
                "intent_alignment_score": intent_res.intent_alignment_score,
                "is_aligned": intent_res.is_aligned,
                "scope_drift_detected": intent_res.scope_drift_detected,
                "drift_reasons": intent_res.drift_reasons,
                "unintended_files": intent_res.unintended_files,
                "missing_stated_items": intent_res.missing_stated_items,
                "total_artifacts_count": intent_res.total_artifacts_count,
                "artifact_findings": [f.model_dump() for f in intent_res.artifact_findings],
            }
            findings.extend(rf.model_dump() for rf in intent_res.to_review_findings())
    except Exception as exc:
        errors.append(f"intent_sweeper:{type(exc).__name__}")
        findings.append(_analyzer_error_finding("intent_sweeper", exc))

    drift_summary: Optional[Dict[str, Any]] = None
    try:
        drift_res = SchemaContractDriftDetector().detect_drift(
            code_or_diff=clean_code,
            filename=safe_filename,
            language=eff_lang,
        )
        if drift_res.has_breaking_changes or drift_res.findings:
            drift_summary = {
                "has_breaking_changes": drift_res.has_breaking_changes,
                "breaking_changes_count": drift_res.breaking_changes_count,
                "warnings_count": drift_res.warnings_count,
                "drift_score": drift_res.drift_score,
                "findings": [f.model_dump() for f in drift_res.findings],
            }
            findings.extend(rf.model_dump() for rf in drift_res.to_review_findings())
    except Exception as exc:
        errors.append(f"schema_drift_detector:{type(exc).__name__}")
        findings.append(_analyzer_error_finding("schema_drift_detector", exc))

    arch_summary: Optional[Dict[str, Any]] = None
    try:
        arch_res = RepoArchitecturalLinter().lint(
            code_or_diff=clean_code,
            filename=safe_filename,
            language=eff_lang,
        )
        if not arch_res.is_compliant or arch_res.findings:
            arch_summary = {
                "overall_arch_score": arch_res.overall_arch_score,
                "is_compliant": arch_res.is_compliant,
                "layer_violations_count": arch_res.layer_violations_count,
                "circular_deps_count": arch_res.circular_deps_count,
                "anti_patterns_count": arch_res.anti_patterns_count,
                "findings": [f.model_dump() for f in arch_res.findings],
            }
            findings.extend(rf.model_dump() for rf in arch_res.to_review_findings())
    except Exception as exc:
        errors.append(f"arch_linter:{type(exc).__name__}")
        findings.append(_analyzer_error_finding("arch_linter", exc))

    return AnalyzeAllResponse(
        effective_language=eff_lang,
        detected_confidence=detect_res.confidence,
        detected_by=detect_res.detected_by,
        clean_code=clean_code,
        pruning_summary=pruning_summary,
        dependency_audit=dep_summary,
        sast_summary=sast_summary,
        test_audit_summary=test_summary,
        intent_audit_summary=intent_summary,
        contract_drift_summary=drift_summary,
        architecture_lint_summary=arch_summary,
        findings=findings,
        errors=errors,
    )


def _build_routers() -> List[Any]:
    internal_router = APIRouter(
        prefix="/internal/v1/analyze",
        tags=["static-analysis-internal"],
        dependencies=[Depends(verify_internal_request)],
    )

    @internal_router.post("/all", response_model=AnalyzeAllResponse)
    async def analyze_all(req: AnalyzeAllRequest) -> AnalyzeAllResponse:
        enforce_code_payload_limits(req.code)
        return await asyncio.to_thread(_run_all_sync, req)

    pub_router = APIRouter(prefix="/api/v1/review", tags=["static-analysis"])

    @pub_router.post("/detect-language", response_model=LanguageDetectResponse)
    async def detect_language(
        req: LanguageDetectRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> LanguageDetectResponse:
        enforce_code_payload_limits(req.code)
        safe_filename = get_cached_sanitizer().sanitize_metadata(req.filename)
        res = await asyncio.to_thread(LanguageDetector().detect, req.code, safe_filename)
        return LanguageDetectResponse(
            detected_language=res.detected_language,
            confidence=res.confidence,
            detected_by=res.detected_by,
            is_ambiguous=res.is_ambiguous,
            candidate_scores=res.candidate_scores,
            supported_languages=sorted(SUPPORTED_LANGUAGES - {"auto"}),
        )

    @pub_router.post("/audit-dependencies", response_model=DependencyAuditResponse)
    async def audit_dependencies(
        req: DependencyAuditRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> DependencyAuditResponse:
        enforce_code_payload_limits(req.manifest_content)
        san = get_cached_sanitizer()
        safe_content = san.sanitize(req.manifest_content).sanitized_code
        safe_filename = san.sanitize_metadata(req.filename)
        res = await asyncio.to_thread(
            DependencyAuditor().audit_dependencies, safe_content, safe_filename
        )
        return DependencyAuditResponse(
            manifest_type=res.manifest_type,
            is_manifest=res.is_manifest,
            total_dependencies_scanned=res.total_dependencies_scanned,
            vulnerable_packages_count=res.vulnerable_packages_count,
            license_violations_count=res.license_violations_count,
            dependencies=[d.model_dump() for d in res.dependencies],
            findings=[f.model_dump() for f in res.findings],
        )

    @pub_router.post("/scan-sast", response_model=SASTScanResponse)
    async def scan_sast(
        req: SASTScanRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> SASTScanResponse:
        enforce_code_payload_limits(req.code)
        san = get_cached_sanitizer()
        safe_code = san.sanitize(req.code).sanitized_code
        safe_filename = san.sanitize_metadata(req.filename)
        res = await asyncio.to_thread(SASTScanner().scan, safe_code, req.language, safe_filename)
        return SASTScanResponse(
            language=res.language,
            total_findings=res.total_findings,
            critical_count=res.critical_count,
            high_count=res.high_count,
            medium_count=res.medium_count,
            low_count=res.low_count,
            findings=[f.model_dump() for f in res.findings],
        )

    @pub_router.post("/audit-tests", response_model=TestAuditResponse)
    async def audit_tests(
        req: TestAuditRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> TestAuditResponse:
        enforce_code_payload_limits(req.code)
        san = get_cached_sanitizer()
        safe_code = san.sanitize(req.code).sanitized_code
        safe_filename = san.sanitize_metadata(req.filename)

        def _run():
            auditor = TestHealthAuditor()
            return (
                auditor.audit_diff(safe_code)
                if is_unified_diff(safe_code)
                else auditor.audit_code(safe_code, safe_filename, req.language)
            )

        res = await asyncio.to_thread(_run)
        return TestAuditResponse(
            is_test_file=res.is_test_file,
            total_test_cases=res.total_test_cases,
            impacted_test_files=res.impacted_test_files,
            has_missing_coverage=res.has_missing_coverage,
            findings=[f.model_dump() for f in res.findings],
        )

    @pub_router.post("/sweep-artifacts", response_model=IntentSweepResponse)
    async def sweep_artifacts(
        req: IntentSweepRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> IntentSweepResponse:
        enforce_code_payload_limits(req.code)
        san = get_cached_sanitizer()
        res = await asyncio.to_thread(
            IntentArtifactSweeper().verify_intent,
            san.sanitize(req.code).sanitized_code,
            san.sanitize_metadata(req.context),
            san.sanitize_metadata(req.filename),
            req.language,
        )
        return IntentSweepResponse(
            intent_alignment_score=res.intent_alignment_score,
            is_aligned=res.is_aligned,
            scope_drift_detected=res.scope_drift_detected,
            drift_reasons=res.drift_reasons,
            unintended_files=res.unintended_files,
            missing_stated_items=res.missing_stated_items,
            total_artifacts_count=res.total_artifacts_count,
            artifact_findings=[f.model_dump() for f in res.artifact_findings],
        )

    @pub_router.post("/detect-contract-drift", response_model=ContractDriftResponse)
    async def detect_contract_drift(
        req: ContractDriftRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> ContractDriftResponse:
        enforce_code_payload_limits(req.code)
        san = get_cached_sanitizer()
        res = await asyncio.to_thread(
            SchemaContractDriftDetector().detect_drift,
            san.sanitize(req.code).sanitized_code,
            san.sanitize_metadata(req.filename),
            req.language,
        )
        return ContractDriftResponse(
            has_breaking_changes=res.has_breaking_changes,
            breaking_changes_count=res.breaking_changes_count,
            warnings_count=res.warnings_count,
            drift_score=res.drift_score,
            findings=[f.model_dump() for f in res.findings],
        )

    @pub_router.post("/lint-architecture", response_model=ArchLintResponse)
    async def lint_architecture(
        req: ArchLintRequest,
        _user: AuthenticatedUser = Depends(require_internal_or_iap_user),
    ) -> ArchLintResponse:
        enforce_code_payload_limits(req.code)
        san = get_cached_sanitizer()
        res = await asyncio.to_thread(
            RepoArchitecturalLinter().lint,
            san.sanitize(req.code).sanitized_code,
            san.sanitize_metadata(req.filename),
            req.language,
        )
        return ArchLintResponse(
            overall_arch_score=res.overall_arch_score,
            is_compliant=res.is_compliant,
            layer_violations_count=res.layer_violations_count,
            circular_deps_count=res.circular_deps_count,
            anti_patterns_count=res.anti_patterns_count,
            findings=[f.model_dump() for f in res.findings],
        )

    return [(internal_router, ""), (pub_router, "")]


def create_app() -> FastAPI:
    return create_service_app(
        "static-analysis",
        title="Code Sarathi — Static Analysis Microservice",
        routers=_build_routers(),
    )


app = create_app()
