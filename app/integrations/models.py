from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SCMProvider(str, Enum):
    GITHUB = "github"
    GITLAB = "gitlab"


class PullRequestRef(BaseModel):
    provider: SCMProvider
    repo_full_name: str = Field(..., min_length=3, max_length=255)
    number: int = Field(..., ge=1)
    head_sha: str = Field(..., min_length=7, max_length=64)
    base_sha: Optional[str] = Field(default=None, max_length=64)
    start_sha: Optional[str] = Field(default=None, max_length=64)
    base_ref: str = Field(default="main", max_length=200)
    head_ref: str = Field(default="feature", max_length=200)
    title: str = Field(default="", max_length=500)
    installation_id: Optional[int] = Field(default=None, ge=1)
    is_fork: bool = False


class InlineReviewComment(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)
    line: int = Field(..., ge=1)
    side: str = Field(default="RIGHT")
    body: str = Field(..., min_length=1, max_length=8000)
    rule_id: Optional[str] = Field(default=None, max_length=64)
    severity: str = Field(default="info", max_length=16)


class ReviewPublishResult(BaseModel):
    provider: SCMProvider
    repo_full_name: str
    number: int
    inline_comments_posted: int = 0
    summary_posted: bool = False
    review_event: str = "COMMENT"
    skipped_unmapped_findings: int = 0
    external_url: Optional[str] = None
    errors: List[str] = Field(default_factory=list)


class WebhookProcessResult(BaseModel):
    provider: SCMProvider
    delivery_id: str
    status: str  # "processed", "ignored", "duplicate", "rejected"
    reason: Optional[str] = None
    review_score: Optional[int] = None
    verdict: Optional[str] = None
    redactions_count: int = 0
    publish_result: Optional[ReviewPublishResult] = None


class ProviderStatus(BaseModel):
    github_app_enabled: bool
    github_configured: bool
    github_allowed_hosts: List[str] = Field(default_factory=list)
    github_allowed_repos_count: int = 0
    gitlab_integration_enabled: bool
    gitlab_configured: bool
    gitlab_allowed_hosts: List[str] = Field(default_factory=list)
    gitlab_allowed_projects_count: int = 0
    auto_pr_enabled: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)
