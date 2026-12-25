from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class AdapterStatus(str, Enum):
    DRAFT = "draft"
    TRAINING = "training"
    EVALUATING = "evaluating"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class TuningExample(BaseModel):
    sdk_name: str = Field(..., min_length=1, max_length=64)
    language: str = Field(..., min_length=1, max_length=32)
    prompt_code: str = Field(..., min_length=1, max_length=20_000)
    expected_review_json: str = Field(..., min_length=2, max_length=20_000)
    source_ref: Optional[str] = Field(default=None, max_length=128)
    ip_rights_attested: bool = False


class DatasetBuildRequest(BaseModel):
    dataset_name: str = Field(..., min_length=2, max_length=64)
    examples: List[TuningExample] = Field(..., min_length=1, max_length=5000)
    ip_rights_attested: bool = False
    exclude_prompt_injection: bool = True


class DatasetBuildResult(BaseModel):
    dataset_id: str
    dataset_name: str
    dataset_sha256: str
    accepted_count: int
    rejected_count: int
    redactions_applied: int
    jsonl_content: str
    rejection_reasons: List[str] = Field(default_factory=list)


class AdapterEvalMetrics(BaseModel):
    precision: float = Field(..., ge=0.0, le=1.0)
    recall: float = Field(..., ge=0.0, le=1.0)
    schema_validity: float = Field(..., ge=0.0, le=1.0)
    p95_latency_ms: float = Field(..., gt=0.0)
    hallucination_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class EvaluationGateResult(BaseModel):
    passed: bool
    reasons: List[str] = Field(default_factory=list)
    metrics: AdapterEvalMetrics


class EnterpriseAdapterRecord(BaseModel):
    adapter_id: str
    display_name: str
    sdk_domain: str
    language: str
    base_model: str
    status: AdapterStatus = AdapterStatus.DRAFT
    vertex_job_name: Optional[str] = None
    vertex_endpoint_model: Optional[str] = None
    gcs_dataset_uri: Optional[str] = None
    dataset_sha256: str
    created_by: str
    approved_by: Optional[str] = None
    eval_result: Optional[EvaluationGateResult] = None
    previous_active_adapter_id: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TuningJobRequest(BaseModel):
    display_name: str = Field(..., min_length=3, max_length=64)
    sdk_domain: str = Field(..., min_length=2, max_length=64)
    language: str = Field(..., min_length=1, max_length=32)
    base_model: str = Field(default="gemini-2.5-flash", max_length=64)
    gcs_dataset_uri: str = Field(..., min_length=6, max_length=512)
    dataset_sha256: str = Field(..., min_length=64, max_length=64)
    epochs: int = Field(default=3, ge=1, le=10)
    adapter_size: int = Field(default=4, ge=1, le=16)
    dry_run: bool = True


class TuningJobResponse(BaseModel):
    adapter: EnterpriseAdapterRecord
    dry_run: bool
    message: str
