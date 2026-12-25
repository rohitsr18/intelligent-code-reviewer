import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from pydantic import BaseModel, Field, field_validator

from app.auth.models import Role
from app.reviewer.models import ReviewAnalysisResult

_RESERVED_DOC_ID_RE = re.compile(r"^__.*__\Z", re.DOTALL)
_CONTROL_OR_WS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\s]")


def validate_firestore_doc_id(doc_id: str, label: str = "resource_id") -> str:
    """Rejects reserved, control/whitespace, path-separating, or oversized Firestore document IDs."""
    if (
        not doc_id
        or doc_id in (".", "..")
        or "/" in doc_id
        or "\\" in doc_id
        or _CONTROL_OR_WS_RE.search(doc_id)
        or _RESERVED_DOC_ID_RE.fullmatch(doc_id)
        or len(doc_id.encode("utf-8")) > 1500
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {label} identifier",
        )
    return doc_id


SUPPORTED_LANGUAGES = {
    "python",
    "javascript",
    "typescript",
    "go",
    "java",
    "rust",
    "cpp",
    "c",
    "csharp",
    "ruby",
    "php",
    "sql",
    "html",
    "css",
    "yaml",
    "json",
    "dockerfile",
    "bash",
    "shell",
    "kotlin",
    "swift",
    "toml",
    "markdown",
    "text",
    "ini",
    "auto",
}


def _validate_supported_language(v: str) -> str:
    lang = v.strip().lower()
    if lang not in SUPPORTED_LANGUAGES:
        raise ValueError(
            f"Unsupported language. Supported: {', '.join(sorted(SUPPORTED_LANGUAGES))}"
        )
    return lang


class LanguageDetectRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)


class LanguageDetectResponse(BaseModel):
    detected_language: str
    confidence: float
    detected_by: str
    is_ambiguous: bool
    candidate_scores: Dict[str, int] = Field(default_factory=dict)
    supported_languages: List[str] = Field(default_factory=list)


class DependencyAuditRequest(BaseModel):
    manifest_content: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)


class DependencyAuditResponse(BaseModel):
    manifest_type: Optional[str] = None
    is_manifest: bool
    total_dependencies_scanned: int
    vulnerable_packages_count: int
    license_violations_count: int
    dependencies: List[Dict[str, Any]] = Field(default_factory=list)
    findings: List[Dict[str, Any]] = Field(default_factory=list)


class SASTScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    language: str = Field(default="auto", max_length=32)
    filename: Optional[str] = Field(default=None, max_length=255)

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class SASTScanResponse(BaseModel):
    language: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    findings: List[Dict[str, Any]] = Field(default_factory=list)


class TestAuditRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)
    language: str = Field(default="auto", max_length=32)

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class TestAuditResponse(BaseModel):
    is_test_file: bool
    total_test_cases: int
    impacted_test_files: List[str] = Field(default_factory=list)
    has_missing_coverage: bool = False
    findings: List[Dict[str, Any]] = Field(default_factory=list)


class IntentSweepRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    context: Optional[str] = Field(default=None, max_length=4000)
    filename: Optional[str] = Field(default=None, max_length=255)
    language: str = Field(default="auto", max_length=32)

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class IntentSweepResponse(BaseModel):
    intent_alignment_score: float
    is_aligned: bool
    scope_drift_detected: bool
    drift_reasons: List[str] = Field(default_factory=list)
    unintended_files: List[str] = Field(default_factory=list)
    missing_stated_items: List[str] = Field(default_factory=list)
    total_artifacts_count: int
    artifact_findings: List[Dict[str, Any]] = Field(default_factory=list)


class ContractDriftRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)
    language: str = Field(default="auto", max_length=32)

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class ContractDriftResponse(BaseModel):
    has_breaking_changes: bool
    breaking_changes_count: int
    warnings_count: int
    drift_score: float
    findings: List[Dict[str, Any]] = Field(default_factory=list)


class ArchLintRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)
    language: str = Field(default="auto", max_length=32)

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class ArchLintResponse(BaseModel):
    overall_arch_score: float
    is_compliant: bool
    layer_violations_count: int
    circular_deps_count: int
    anti_patterns_count: int
    findings: List[Dict[str, Any]] = Field(default_factory=list)


ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class PacketCompressRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    language: str = Field(default="auto", max_length=32)
    filename: Optional[str] = Field(default=None, max_length=255)
    tier1_only: bool = False

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class PacketCompressResponse(BaseModel):
    original_chars: int
    compressed_chars: int
    reduction_pct: float
    estimated_tokens_saved: int
    compressed_packet: str
    preserved_symbols: List[str] = Field(default_factory=list)
    tier1_skipped_llm: bool = False
    skip_reason: Optional[str] = None


class AutoResolveRequest(BaseModel):
    previous_findings: List[Dict[str, Any]] = Field(default_factory=list, max_length=500)
    current_findings: List[Dict[str, Any]] = Field(default_factory=list, max_length=500)


class AutoResolveResponse(BaseModel):
    resolved_count: int
    persisting_count: int
    new_findings_count: int
    resolved_findings: List[Dict[str, Any]] = Field(default_factory=list)
    auto_resolve_summary: str


class SlopDetectRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)
    language: str = Field(default="auto", max_length=32)

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)


class SlopDetectResponse(BaseModel):
    slop_score: int
    total_findings: int
    dead_code_count: int
    abstraction_count: int
    duplication_count: int
    hallucination_count: int
    missing_branch_tests_count: int
    findings: List[Dict[str, Any]] = Field(default_factory=list)


class BlastRadiusRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)
    churn_counts: Optional[Dict[str, int]] = None
    repo_imports: Optional[Dict[str, List[str]]] = None


class BlastRadiusResponse(BaseModel):
    risk_score: int
    risk_level: str
    routing_recommendation: str
    recommended_reviewers: List[str] = Field(default_factory=list)
    changed_files: List[str] = Field(default_factory=list)
    hotspot_files: List[str] = Field(default_factory=list)
    high_risk_files: List[str] = Field(default_factory=list)
    high_fan_in_symbols: List[str] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)


class MCPScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)


class MCPScanResponse(BaseModel):
    total_findings: int
    critical_count: int
    high_count: int
    is_safe: bool
    findings: List[Dict[str, Any]] = Field(default_factory=list)


class ReviewSubmissionRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    language: str = Field(default="auto", max_length=32)
    filename: Optional[str] = Field(default=None, max_length=255)
    repo_name: Optional[str] = Field(default=None, max_length=200)
    branch: Optional[str] = Field(default=None, max_length=200)
    context: Optional[str] = Field(default=None, max_length=4000)
    min_severity: Optional[str] = Field(default="low", max_length=16)
    model: Optional[str] = Field(
        default=None,
        max_length=64,
        description="Optional LLM model ID from Gemini, GPT, or Claude (defaults to server flagship).",
    )
    model_inversion: bool = Field(
        default=False,
        description="Route review to a different model family than the model that authored the code.",
    )
    author_model: Optional[str] = Field(
        default=None,
        max_length=64,
        description="Optional hint of which model family wrote the code (claude, gpt, gemini, auto).",
    )
    tier1_only: bool = Field(
        default=False,
        description="Run zero-cost deterministic analyzers only without calling an LLM.",
    )
    compress_context: bool = Field(
        default=False,
        description="Build a token-compressed Review Packet before calling the LLM.",
    )
    quiet_mode: bool = Field(
        default=True,
        description="Bundle minor nitpicks into one collapsed quiet digest.",
    )
    evidence_gate: bool = Field(
        default=True,
        description="Suppress speculative AI findings lacking line/file/symbol/rule evidence.",
    )
    previous_findings: Optional[List[Dict[str, Any]]] = Field(
        default=None,
        description="Optional findings from the previous commit/revision for auto-resolve tracking.",
    )

    @field_validator("model")
    @classmethod
    def validate_model(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not v.strip():
            return None
        from app.reviewer.model_registry import SUPPORTED_MODEL_IDS, get_model_spec

        spec = get_model_spec(v)
        if spec is None:
            raise ValueError(f"Unsupported model. Supported: {', '.join(SUPPORTED_MODEL_IDS)}")
        return spec.id

    @field_validator("language")
    @classmethod
    def validate_language(cls, v: str) -> str:
        return _validate_supported_language(v)

    @field_validator("min_severity")
    @classmethod
    def validate_min_severity(cls, v: Optional[str]) -> str:
        sev = (v or "low").strip().lower()
        if sev not in ALLOWED_SEVERITIES:
            raise ValueError(
                f"Unsupported min_severity. Supported: {', '.join(sorted(ALLOWED_SEVERITIES))}"
            )
        return sev


class RedactionSummary(BaseModel):
    secret_type: str
    redaction_token: str
    line_number: Optional[int] = None


class ReviewSubmissionResponse(BaseModel):
    review_id: str
    status: str
    original_line_count: int
    redactions_count: int
    redactions: List[RedactionSummary] = Field(default_factory=list)
    risk_score: float
    is_safe_prompt: bool
    flags: List[str] = Field(default_factory=list)
    submitted_by: str
    submitted_at: datetime
    filename: Optional[str] = None
    language: str
    detected_language_confidence: Optional[float] = None
    detected_by: Optional[str] = None
    rules_applied_count: int = 0
    pruning_summary: Optional[Dict[str, Any]] = None
    dependency_audit: Optional[Dict[str, Any]] = None
    sast_summary: Optional[Dict[str, Any]] = None
    test_audit_summary: Optional[Dict[str, Any]] = None
    intent_audit_summary: Optional[Dict[str, Any]] = None
    contract_drift_summary: Optional[Dict[str, Any]] = None
    architecture_lint_summary: Optional[Dict[str, Any]] = None
    model_inversion_info: Optional[Dict[str, Any]] = None
    packet_summary: Optional[Dict[str, Any]] = None
    evidence_gate_summary: Optional[Dict[str, Any]] = None
    quiet_mode_digest: Optional[Dict[str, Any]] = None
    resolved_findings: List[Dict[str, Any]] = Field(default_factory=list)
    slop_summary: Optional[Dict[str, Any]] = None
    blast_radius_summary: Optional[Dict[str, Any]] = None
    mcp_security_summary: Optional[Dict[str, Any]] = None
    analysis: Optional[ReviewAnalysisResult] = None


class ReviewDetailResponse(BaseModel):
    review_id: str
    status: str
    submitted_by: str
    submitted_at: datetime
    filename: Optional[str] = None
    language: str
    original_line_count: int
    redactions_count: int
    sanitized_code: str
    risk_score: float
    is_safe_prompt: bool
    flags: List[str] = Field(default_factory=list)
    rules_applied_count: int = 0
    feedback: Optional[Dict[str, Any]] = None
    session_id: Optional[str] = None
    pruning_summary: Optional[Dict[str, Any]] = None
    dependency_audit: Optional[Dict[str, Any]] = None
    sast_summary: Optional[Dict[str, Any]] = None
    test_audit_summary: Optional[Dict[str, Any]] = None
    intent_audit_summary: Optional[Dict[str, Any]] = None
    contract_drift_summary: Optional[Dict[str, Any]] = None
    architecture_lint_summary: Optional[Dict[str, Any]] = None
    model_inversion_info: Optional[Dict[str, Any]] = None
    packet_summary: Optional[Dict[str, Any]] = None
    evidence_gate_summary: Optional[Dict[str, Any]] = None
    quiet_mode_digest: Optional[Dict[str, Any]] = None
    resolved_findings: List[Dict[str, Any]] = Field(default_factory=list)
    slop_summary: Optional[Dict[str, Any]] = None
    blast_radius_summary: Optional[Dict[str, Any]] = None
    mcp_security_summary: Optional[Dict[str, Any]] = None
    analysis: Optional[ReviewAnalysisResult] = None


class UserSessionResponse(BaseModel):
    user_id: str
    email: str
    role: Role
    is_admin: bool
    hosted_domain: Optional[str] = None
