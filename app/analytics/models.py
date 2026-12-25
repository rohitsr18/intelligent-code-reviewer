import hashlib
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

_RULE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{1,63}\Z")


def pseudonymize_email(email: Optional[str]) -> str:
    """Returns a non-reversible pseudonymous identifier for BI telemetry."""
    if not email:
        return ""
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:16]
    return f"pseudo-{digest}"


class RuleCategory(str, Enum):
    SECURITY = "security"
    PERFORMANCE = "performance"
    ARCHITECTURE = "architecture"
    BUG = "bug"
    STYLE = "style"


class RuleSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class HistoricalRule(BaseModel):
    rule_id: str = Field(..., description="Unique rule code, e.g. SEC-001 or PERF-PY-01")
    title: str = Field(..., description="Short summary of the rule")
    language: str = Field(
        default="all", description="Target language: python, typescript, all, etc."
    )
    category: RuleCategory = Field(default=RuleCategory.ARCHITECTURE)
    severity: RuleSeverity = Field(default=RuleSeverity.MEDIUM)
    pattern_or_anti_pattern: str = Field(..., description="Description of anti-pattern to avoid")
    guidance: str = Field(..., description="Clear remediation advice")
    tags: List[str] = Field(default_factory=list, description="Categorization tags")
    is_active: bool = Field(default=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: str = Field(default="system")

    @field_validator("language")
    @classmethod
    def normalize_language(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("rule_id")
    @classmethod
    def normalize_rule_id(cls, v: str) -> str:
        norm = v.strip().upper()
        if not _RULE_ID_RE.fullmatch(norm):
            raise ValueError("Invalid rule_id format (must match ^[A-Z0-9][A-Z0-9._-]{1,63}$)")
        return norm

    def to_prompt_instruction(self) -> str:
        return f"[{self.rule_id}] {self.title} ({self.severity.value.upper()}): {self.guidance}"


class RuleIngestResult(BaseModel):
    total_rows: int
    imported_count: int
    rejected_count: int
    errors: List[str] = Field(default_factory=list)
    imported_rules: List[HistoricalRule] = Field(default_factory=list)


class ReviewAnalyticsEvent(BaseModel):
    review_id: str
    user_id: str
    user_email: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    filename: Optional[str] = None
    language: str
    original_line_count: int = Field(default=0, ge=0)
    sanitized_secrets_count: int = Field(default=0, ge=0)
    prompt_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    overall_score: int = Field(default=0, ge=0, le=100)
    total_findings: int = Field(default=0, ge=0)
    findings_critical: int = Field(default=0, ge=0)
    findings_high: int = Field(default=0, ge=0)
    findings_medium: int = Field(default=0, ge=0)
    findings_low: int = Field(default=0, ge=0)
    findings_info: int = Field(default=0, ge=0)
    model_used: str = "mock-engine"
    evaluation_latency_ms: float = Field(default=0.0, ge=0.0)
    rules_applied_count: int = Field(default=0, ge=0)
    matched_rule_ids: List[str] = Field(default_factory=list)
    review_status: str = "accepted"

    def to_bigquery_row(self) -> Dict[str, Any]:
        return {
            "review_id": self.review_id,
            "user_id": self.user_id,
            "user_email": pseudonymize_email(self.user_email),
            "timestamp": self.timestamp.isoformat(),
            "filename": self.filename,
            "language": self.language.lower(),
            "original_line_count": self.original_line_count,
            "sanitized_secrets_count": self.sanitized_secrets_count,
            "prompt_risk_score": float(self.prompt_risk_score),
            "overall_score": self.overall_score,
            "total_findings": self.total_findings,
            "findings_critical": self.findings_critical,
            "findings_high": self.findings_high,
            "findings_medium": self.findings_medium,
            "findings_low": self.findings_low,
            "findings_info": self.findings_info,
            "model_used": self.model_used,
            "evaluation_latency_ms": float(self.evaluation_latency_ms),
            "rules_applied_count": self.rules_applied_count,
            "matched_rule_ids": self.matched_rule_ids,
            "review_status": self.review_status,
        }
