from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from app.integrations.models import SCMProvider


class AutoPRStatus(str, Enum):
    PLANNED = "planned"
    DRY_RUN = "dry_run"
    CREATED = "created"
    REJECTED = "rejected"
    FAILED = "failed"


class AutoPRPlanStep(BaseModel):
    step: str
    status: str  # "passed", "skipped", "blocked", "completed"
    detail: str


class FilePatch(BaseModel):
    file_path: str
    original_content: str
    patched_content: str
    unified_diff: str
    applied_rule_ids: List[str] = Field(default_factory=list)
    verification_method: str
    lines_changed: int = Field(default=0, ge=0)


class AutoPRPlan(BaseModel):
    plan_id: str
    review_id: str
    status: AutoPRStatus
    branch_name: str
    patches: List[FilePatch] = Field(default_factory=list)
    skipped_findings: List[Dict[str, str]] = Field(default_factory=list)
    steps: List[AutoPRPlanStep] = Field(default_factory=list)
    total_bytes: int = Field(default=0, ge=0)
    requires_human_review: bool = True
    auto_merge_allowed: bool = False
    rollback_instructions: str = ""


class AutoPRPlanRequest(BaseModel):
    review_id: str = Field(..., min_length=1, max_length=128)
    file_contents: Dict[str, str] = Field(default_factory=dict)
    finding_indices: Optional[List[int]] = None


class AutoPRCreateRequest(BaseModel):
    provider: SCMProvider
    repo_full_name: str = Field(..., min_length=3, max_length=255)
    base_branch: str = Field(default="main", min_length=1, max_length=128)
    review_id: str = Field(..., min_length=1, max_length=128)
    file_contents: Dict[str, str] = Field(default_factory=dict)
    finding_indices: Optional[List[int]] = None
    installation_id: Optional[int] = Field(default=None, ge=1)
    dry_run: bool = True
    draft: bool = True
    pr_title: Optional[str] = Field(default=None, max_length=160)


class AutoPRResult(BaseModel):
    plan: AutoPRPlan
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None
    branch_name: str
    committed_files: List[str] = Field(default_factory=list)
    message: str
