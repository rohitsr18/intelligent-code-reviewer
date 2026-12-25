"""Agentic multi-step Auto-PR orchestrator (strictly human-gated, Draft PRs, never auto-merges)."""

import logging
import uuid
from typing import Dict, List, Optional

from app.autofix.models import (
    AutoPRCreateRequest,
    AutoPRPlan,
    AutoPRPlanStep,
    AutoPRResult,
    AutoPRStatus,
)
from app.autofix.patch_builder import build_verified_patches, validate_branch_name
from app.core.config import Settings, get_settings
from app.integrations.models import SCMProvider
from app.integrations.security import is_repo_allowlisted, validate_repo_slug
from app.integrations.service import IntegrationService, get_integration_service
from app.reviewer.models import ReviewFinding
from app.storage.models import ReviewDocument

logger = logging.getLogger(__name__)


def _build_pr_body(plan: AutoPRPlan, review_id: str) -> str:
    lines = [
        "## Code Sarathi Verified Auto-Fix (Draft)",
        "",
        f"Generated from review `{review_id}` (plan `{plan.plan_id}`).",
        "",
        "> **Human Review Required:** This pull request was opened in **Draft** mode by Code Sarathi and is **never auto-merged**. Review all diffs and run full CI tests before merging.",
        "",
        "### Verification Gates Passed",
    ]
    for step in plan.steps:
        if step.status == "passed":
            lines.append(f"- `{step.step}`: {step.detail}")
    lines.extend(["", "### Modified Files"])
    for patch in plan.patches:
        rules = ", ".join(patch.applied_rule_ids) if patch.applied_rule_ids else "verified-fix"
        lines.append(
            f"- `{patch.file_path}` ({patch.lines_changed} lines changed, `{patch.verification_method}`, rules: {rules})"
        )
    if plan.skipped_findings:
        lines.extend(["", "### Skipped Findings (Manual Action Needed)"])
        for item in plan.skipped_findings[:15]:
            lines.append(f"- **{item.get('title', 'Finding')}**: {item.get('reason', 'skipped')}")
    lines.extend(["", "### Rollback", plan.rollback_instructions])
    return "\n".join(lines)


class AutoPRAgent:
    """Plans, verifies, and opens isolated Draft PRs/MRs for verified one-click fixes."""

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        integration_service: Optional[IntegrationService] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._integration_service = integration_service

    def _get_integrations(self) -> IntegrationService:
        return self._integration_service or get_integration_service()

    def build_plan(
        self,
        *,
        review: ReviewDocument,
        file_contents: Optional[Dict[str, str]] = None,
        finding_indices: Optional[List[int]] = None,
    ) -> AutoPRPlan:
        plan_id = uuid.uuid4().hex[:12]
        prefix = self.settings.auto_pr_branch_prefix.strip().strip("/")
        branch_name = validate_branch_name(f"{prefix}/{plan_id}")

        raw_findings = (review.analysis or {}).get("findings") or []
        findings = [ReviewFinding.model_validate(f) for f in raw_findings]

        sources = dict(file_contents or {})
        if not sources and review.filename and review.sanitized_code:
            sources[review.filename] = review.sanitized_code

        patches, skipped, steps, total_bytes = build_verified_patches(
            findings=findings,
            file_contents=sources,
            default_filename=review.filename,
            default_language=review.language,
            finding_indices=finding_indices,
            max_files=self.settings.auto_pr_max_files,
            max_patch_bytes=self.settings.auto_pr_max_patch_bytes,
            entropy_threshold=self.settings.entropy_threshold,
        )
        status_val = AutoPRStatus.PLANNED if patches else AutoPRStatus.REJECTED
        return AutoPRPlan(
            plan_id=plan_id,
            review_id=review.review_id,
            status=status_val,
            branch_name=branch_name,
            patches=patches,
            skipped_findings=skipped,
            steps=steps,
            total_bytes=total_bytes,
            requires_human_review=True,
            auto_merge_allowed=False,
            rollback_instructions=f"Close this Draft PR and delete branch `{branch_name}` (or revert the merge commit if merged).",
        )

    async def execute_auto_pr(
        self,
        *,
        request: AutoPRCreateRequest,
        review: ReviewDocument,
        actor_user_id: str,
    ) -> AutoPRResult:
        safe_repo = validate_repo_slug(request.repo_full_name)
        safe_base = validate_branch_name(request.base_branch)

        plan = self.build_plan(
            review=review,
            file_contents=request.file_contents,
            finding_indices=request.finding_indices,
        )
        if not plan.patches:
            return AutoPRResult(
                plan=plan,
                branch_name=plan.branch_name,
                message="No eligible AST/JSON-verified fixes passed all safety gates.",
            )

        if request.dry_run:
            plan.status = AutoPRStatus.DRY_RUN
            plan.steps.append(
                AutoPRPlanStep(
                    step="create_branch_and_draft_pr",
                    status="skipped",
                    detail="Dry-run mode enabled; no branch or PR was created.",
                )
            )
            return AutoPRResult(
                plan=plan,
                branch_name=plan.branch_name,
                committed_files=[],
                message="Dry-run plan generated and verified. Set dry_run=false with AUTO_PR_ENABLED=true to open Draft PR.",
            )

        if not self.settings.auto_pr_enabled:
            raise RuntimeError("AUTO_PR_ENABLED is false; remote Auto-PR creation is disabled.")

        integrations = self._get_integrations()
        file_map = {p.file_path: p.patched_content for p in plan.patches}
        pr_title = (
            request.pr_title
            or f"fix(code-sarathi): apply verified fixes from review {review.review_id[:8]}"
        )
        pr_body = _build_pr_body(plan, review.review_id)
        commit_msg = f"fix: apply Code Sarathi verified patch plan {plan.plan_id}"

        if request.provider == SCMProvider.GITHUB:
            if not is_repo_allowlisted(safe_repo, self.settings.github_allowed_repos):
                raise PermissionError("Repository is not in GITHUB_ALLOWED_REPOS")
            if not request.installation_id:
                raise ValueError("installation_id is required for GitHub Auto-PR creation")
            gh = integrations.get_github_client()
            token = await gh.get_installation_token(request.installation_id)
            pr_data = await gh.create_branch_commit_and_pr(
                repo=safe_repo,
                base_branch=safe_base,
                new_branch=plan.branch_name,
                files=file_map,
                commit_message=commit_msg,
                pr_title=pr_title,
                pr_body=pr_body,
                token=token,
                draft=True,  # Always create Draft PRs for mandatory human review
            )
            pr_url = pr_data.get("html_url")
            pr_num = pr_data.get("number")
        else:
            if not is_repo_allowlisted(safe_repo, self.settings.gitlab_allowed_projects):
                raise PermissionError("Project is not in GITLAB_ALLOWED_PROJECTS")
            gl = integrations.get_gitlab_client()
            mr_data = await gl.create_branch_commit_and_mr(
                project_path=safe_repo,
                base_branch=safe_base,
                new_branch=plan.branch_name,
                files=file_map,
                commit_message=commit_msg,
                mr_title=pr_title,
                mr_description=pr_body,
                draft=True,
            )
            pr_url = mr_data.get("web_url")
            pr_num = mr_data.get("iid")

        plan.status = AutoPRStatus.CREATED
        plan.steps.append(
            AutoPRPlanStep(
                step="create_branch_and_draft_pr",
                status="completed",
                detail=f"Opened Draft PR/MR #{pr_num} on branch '{plan.branch_name}'.",
            )
        )
        logger.info(
            "AUDIT auto_pr_created actor=%s provider=%s repo=%s branch=%s pr=%s files=%d",
            actor_user_id,
            request.provider.value,
            safe_repo,
            plan.branch_name,
            pr_num,
            len(file_map),
        )
        return AutoPRResult(
            plan=plan,
            pr_url=pr_url,
            pr_number=pr_num,
            branch_name=plan.branch_name,
            committed_files=sorted(file_map.keys()),
            message="Draft PR/MR created successfully. Human approval is required before merge.",
        )


_auto_pr_agent_instance: Optional[AutoPRAgent] = None


def get_auto_pr_agent() -> AutoPRAgent:
    global _auto_pr_agent_instance
    if _auto_pr_agent_instance is None:
        _auto_pr_agent_instance = AutoPRAgent()
    return _auto_pr_agent_instance
