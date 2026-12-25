from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class FindingCategory(str, Enum):
    BUG = "bug"
    ARCHITECTURE = "architecture"
    SECURITY = "security"
    PERFORMANCE = "performance"
    GROWTH = "growth"
    STYLE = "style"
    MAINTAINABILITY = "maintainability"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ReviewVerdict(str, Enum):
    APPROVE = "APPROVE"
    REQUEST_CHANGES = "REQUEST_CHANGES"
    COMMENT = "COMMENT"


class CategoryScores(BaseModel):
    """Fixed-schema category scores compatible with both Vertex AI and direct Gemini API."""

    bugs: int = Field(default=90, ge=0, le=100)
    architecture: int = Field(default=90, ge=0, le=100)
    security: int = Field(default=90, ge=0, le=100)
    performance: int = Field(default=90, ge=0, le=100)
    maintainability: int = Field(default=90, ge=0, le=100)


class ReviewFinding(BaseModel):
    category: FindingCategory
    severity: FindingSeverity
    title: str
    description: str
    line_start: Optional[int] = Field(default=None, ge=1)
    line_end: Optional[int] = Field(default=None, ge=1)
    suggested_fix: Optional[str] = None
    rule_id: Optional[str] = None
    is_fix_valid: bool = True
    fix_validation_note: Optional[str] = None
    validation_method: Optional[str] = None
    syntax_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    impact: Optional[str] = None
    fix_explanation: Optional[str] = None


class GrowthTip(BaseModel):
    topic: str
    advice: str
    learning_resource: Optional[str] = None

    @field_validator("learning_resource")
    @classmethod
    def validate_learning_url(cls, v: Optional[str]) -> Optional[str]:
        if not v:
            return None
        stripped = v.strip()
        if stripped.lower().startswith("https://"):
            return stripped
        return None


class LLMReviewOutput(BaseModel):
    """Minimal LLM-facing response schema (excludes server-owned flags and style_nits)."""

    overall_score: int = Field(ge=0, le=100)
    summary: str
    verdict: Optional[ReviewVerdict] = None
    verdict_rationale: Optional[str] = None
    category_scores: CategoryScores = Field(default_factory=CategoryScores)
    findings: List[ReviewFinding] = Field(default_factory=list)
    growth_tips: List[GrowthTip] = Field(default_factory=list)
    quick_wins: List[str] = Field(default_factory=list)
    key_risks: List[str] = Field(default_factory=list)
    effort_estimate: Optional[str] = None


class ReviewAnalysisResult(BaseModel):
    overall_score: int = Field(ge=0, le=100)
    summary: str
    verdict: Optional[str] = None
    verdict_rationale: Optional[str] = None
    category_scores: Dict[str, int] = Field(default_factory=dict)
    findings: List[ReviewFinding] = Field(default_factory=list)
    style_nits: List[ReviewFinding] = Field(default_factory=list)
    noise_reduction_applied: bool = False
    growth_tips: List[GrowthTip] = Field(default_factory=list)
    quick_wins: List[str] = Field(default_factory=list)
    key_risks: List[str] = Field(default_factory=list)
    effort_estimate: Optional[str] = None
    model_used: str = "gemini-3.8-flash"
    evaluation_latency_ms: float = Field(default=0.0, ge=0.0)
    total_files_reviewed: Optional[int] = Field(default=1, ge=0)
    fast_path_files_count: Optional[int] = Field(default=0, ge=0)
    parallel_speedup_factor: Optional[float] = Field(default=1.0, ge=0.0)
    is_truncated: bool = False
    is_fallback: bool = False
    truncation_warning: Optional[str] = None

    @field_validator("verdict")
    @classmethod
    def normalize_verdict(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        upper = v.strip().upper()
        if not upper:
            return None
        if upper in ("APPROVE", "COMMENT", "REQUEST_CHANGES"):
            return upper
        return "COMMENT"

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == FindingSeverity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == FindingSeverity.HIGH)
