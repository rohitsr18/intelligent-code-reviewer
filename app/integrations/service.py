"""Orchestration service for native GitHub App and GitLab inline PR/MR reviews."""

import logging
from typing import Dict, List, Optional, Set, Tuple

from app.core.config import Settings, get_settings
from app.integrations.github_client import GitHubAppClient
from app.integrations.gitlab_client import GitLabClient
from app.integrations.models import (
    InlineReviewComment,
    ProviderStatus,
    PullRequestRef,
    SCMProvider,
    WebhookProcessResult,
)
from app.integrations.security import (
    DeliveryReplayGuard,
    build_diff_added_line_map,
    format_inline_comment_body,
    format_summary_body,
    is_repo_allowlisted,
    parse_finding_file_and_line,
    validate_repo_slug,
)
from app.reviewer.batch_engine import BatchReviewEngine
from app.reviewer.diff_pruner import DiffPruner
from app.reviewer.engine import BaseReviewEngine, canonicalize_review_result, get_review_engine
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer

logger = logging.getLogger(__name__)


def _map_findings_to_inline_comments(
    findings: List[ReviewFinding],
    added_line_map: Dict[str, Set[int]],
) -> Tuple[List[InlineReviewComment], int]:
    """Maps findings strictly onto newly added hunk lines so SCM APIs never reject with 422."""
    default_file = next(iter(added_line_map.keys())) if len(added_line_map) == 1 else None
    comments: List[InlineReviewComment] = []
    skipped = 0
    seen: Set[Tuple[str, int, str]] = set()

    for finding in findings:
        path, line_no = parse_finding_file_and_line(finding, default_file=default_file)
        if not path or not line_no or path not in added_line_map:
            skipped += 1
            continue
        if line_no not in added_line_map[path]:
            skipped += 1
            continue
        sig = (path, line_no, finding.title)
        if sig in seen:
            continue
        seen.add(sig)
        comments.append(
            InlineReviewComment(
                path=path,
                line=line_no,
                side="RIGHT",
                body=format_inline_comment_body(finding),
                rule_id=finding.rule_id,
                severity=finding.severity.value,
            )
        )
    return comments, skipped


class IntegrationService:
    """Handles webhook review orchestration with DLP, PromptGuard, replay protection, and inline comments."""

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        engine: Optional[BaseReviewEngine] = None,
        github_client: Optional[GitHubAppClient] = None,
        gitlab_client: Optional[GitLabClient] = None,
        replay_guard: Optional[DeliveryReplayGuard] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._engine = engine
        self._github_client = github_client
        self._gitlab_client = gitlab_client
        self.replay_guard = replay_guard or DeliveryReplayGuard()

    def _get_engine(self) -> BaseReviewEngine:
        return self._engine or get_review_engine()

    def get_github_client(self) -> GitHubAppClient:
        if self._github_client is not None:
            return self._github_client
        if not (
            self.settings.github_app_id
            and self.settings.github_app_private_key_pem
        ):
            raise RuntimeError("GitHub App credentials are not configured")
        return GitHubAppClient(
            app_id=self.settings.github_app_id,
            private_key_pem=self.settings.github_app_private_key_pem.get_secret_value(),
            api_base_url=self.settings.github_api_base_url,
            allowed_hosts=self.settings.github_allowed_hosts,
        )

    def get_gitlab_client(self) -> GitLabClient:
        if self._gitlab_client is not None:
            return self._gitlab_client
        if not self.settings.gitlab_access_token:
            raise RuntimeError("GitLab access token is not configured")
        return GitLabClient(
            access_token=self.settings.gitlab_access_token.get_secret_value(),
            api_base_url=self.settings.gitlab_api_base_url,
            allowed_hosts=self.settings.gitlab_allowed_hosts,
        )

    def get_status(self) -> ProviderStatus:
        gh_cfg = bool(
            self.settings.github_app_id
            and self.settings.github_app_private_key_pem
            and self.settings.github_webhook_secret
        )
        gl_cfg = bool(
            self.settings.gitlab_access_token
            and self.settings.gitlab_webhook_secret
        )
        return ProviderStatus(
            github_app_enabled=self.settings.github_app_enabled,
            github_configured=gh_cfg,
            github_allowed_hosts=list(self.settings.github_allowed_hosts),
            github_allowed_repos_count=len(self.settings.github_allowed_repos),
            gitlab_integration_enabled=self.settings.gitlab_integration_enabled,
            gitlab_configured=gl_cfg,
            gitlab_allowed_hosts=list(self.settings.gitlab_allowed_hosts),
            gitlab_allowed_projects_count=len(self.settings.gitlab_allowed_projects),
            auto_pr_enabled=self.settings.auto_pr_enabled,
        )

    async def _run_guarded_diff_review(
        self, raw_diff: str, context: str
    ) -> Tuple[ReviewAnalysisResult, int, List[str]]:
        sanitizer = CodeSanitizer(
            entropy_threshold=self.settings.entropy_threshold,
            scan_secrets=self.settings.secret_scanning_enabled,
            scan_pii=self.settings.pii_redaction_enabled,
        )
        guard = PromptGuard()

        pruner = DiffPruner()
        prune_res = pruner.prune_diff(raw_diff)
        sanitized_warnings = [
            sanitizer.sanitize_metadata(w) or "Suspicious lockfile registry URL"
            for w in prune_res.supply_chain_warnings
        ]
        all_pruned = prune_res.pruned_files_count > 0 and not prune_res.clean_diff.strip()
        diff_to_review = "" if all_pruned else (prune_res.clean_diff or raw_diff)

        san_res = sanitizer.sanitize(diff_to_review)
        safe_ctx = sanitizer.sanitize_metadata(context) or ""
        guard_res = guard.inspect_and_wrap(
            code=san_res.sanitized_code or " ",
            language="diff",
            context=safe_ctx,
        )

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

        if guard_res.risk_score >= 0.9:
            analysis = ReviewAnalysisResult(
                overall_score=60,
                summary="AI review skipped due to high-risk prompt injection detection.",
                verdict="REQUEST_CHANGES",
                category_scores={"security": 50},
                findings=[
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        title="AI Review Blocked by Prompt-Injection Guard",
                        description=f"Detected high-risk prompt injection flags: {', '.join(guard_res.flags)}",
                        rule_id="PROMPT-GUARD-001",
                    )
                ] + sc_findings,
                model_used="prompt-guard-blocked",
            )
        elif all_pruned:
            analysis = ReviewAnalysisResult(
                overall_score=65 if sc_findings else 100,
                summary="All modified files were excluded as generated/lockfile/asset files.",
                verdict="REQUEST_CHANGES" if sc_findings else "APPROVE",
                category_scores={"security": 65 if sc_findings else 100},
                findings=sc_findings,
                model_used="diff-pruner-fast-path",
            )
        else:
            batch = BatchReviewEngine(engine=self._get_engine())
            analysis = await batch.analyze_diff_parallel(
                raw_diff=san_res.sanitized_code,
                skip_pruning=True,
                context=guard_res.sanitized_context or safe_ctx,
            )
            if sc_findings:
                analysis.findings = sc_findings + analysis.findings
            if not guard_res.is_safe:
                analysis.findings.insert(
                    0,
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        title="Prompt-Injection Risk Warning",
                        description=f"Flags: {', '.join(guard_res.flags)}",
                        rule_id="PROMPT-GUARD-WARN-001",
                    ),
                )

        analysis = NoiseFilter().filter_and_consolidate(analysis)
        analysis = canonicalize_review_result(analysis)
        return analysis, san_res.total_redactions, sanitized_warnings

    async def process_github_pr(
        self,
        *,
        pr_ref: PullRequestRef,
        delivery_id: str,
    ) -> WebhookProcessResult:
        if not self.replay_guard.mark_if_new(f"gh:{delivery_id}"):
            return WebhookProcessResult(
                provider=SCMProvider.GITHUB,
                delivery_id=delivery_id,
                status="duplicate",
                reason="Webhook delivery already processed",
            )
        if pr_ref.is_fork:
            return WebhookProcessResult(
                provider=SCMProvider.GITHUB,
                delivery_id=delivery_id,
                status="ignored",
                reason="Fork pull requests are skipped by default for security",
            )
        safe_repo = validate_repo_slug(pr_ref.repo_full_name)
        if self.settings.github_allowed_repos and not is_repo_allowlisted(
            safe_repo, self.settings.github_allowed_repos
        ):
            return WebhookProcessResult(
                provider=SCMProvider.GITHUB,
                delivery_id=delivery_id,
                status="rejected",
                reason="Repository is not in GITHUB_ALLOWED_REPOS",
            )
        if not pr_ref.installation_id:
            return WebhookProcessResult(
                provider=SCMProvider.GITHUB,
                delivery_id=delivery_id,
                status="rejected",
                reason="Missing GitHub App installation ID",
            )

        client = self.get_github_client()
        token = await client.get_installation_token(pr_ref.installation_id)
        raw_diff = await client.get_pr_diff(safe_repo, pr_ref.number, token)

        analysis, redactions_count, sc_warnings = await self._run_guarded_diff_review(
            raw_diff, context=pr_ref.title
        )
        added_map = build_diff_added_line_map(raw_diff)
        inline_comments, skipped = _map_findings_to_inline_comments(
            analysis.findings, added_map
        )
        summary_body = format_summary_body(
            analysis,
            redactions_count=redactions_count,
            unmapped_count=skipped,
            supply_chain_warnings=sc_warnings,
        )
        publish_result = await client.post_pr_review(
            repo=safe_repo,
            pr_number=pr_ref.number,
            commit_sha=pr_ref.head_sha,
            summary_body=summary_body,
            verdict=analysis.verdict or "COMMENT",
            comments=inline_comments,
            token=token,
            skipped_unmapped=skipped,
        )
        logger.info(
            "AUDIT github_pr_review repo=%s pr=%d inline=%d skipped=%d score=%d",
            safe_repo,
            pr_ref.number,
            publish_result.inline_comments_posted,
            skipped,
            analysis.overall_score,
        )
        return WebhookProcessResult(
            provider=SCMProvider.GITHUB,
            delivery_id=delivery_id,
            status="processed",
            review_score=analysis.overall_score,
            verdict=analysis.verdict,
            redactions_count=redactions_count,
            publish_result=publish_result,
        )

    async def process_gitlab_mr(
        self,
        *,
        pr_ref: PullRequestRef,
        delivery_id: str,
    ) -> WebhookProcessResult:
        if not self.replay_guard.mark_if_new(f"gl:{delivery_id}"):
            return WebhookProcessResult(
                provider=SCMProvider.GITLAB,
                delivery_id=delivery_id,
                status="duplicate",
                reason="Webhook delivery already processed",
            )
        if pr_ref.is_fork:
            return WebhookProcessResult(
                provider=SCMProvider.GITLAB,
                delivery_id=delivery_id,
                status="ignored",
                reason="Fork merge requests are skipped by default for security",
            )
        safe_project = validate_repo_slug(pr_ref.repo_full_name)
        if self.settings.gitlab_allowed_projects and not is_repo_allowlisted(
            safe_project, self.settings.gitlab_allowed_projects
        ):
            return WebhookProcessResult(
                provider=SCMProvider.GITLAB,
                delivery_id=delivery_id,
                status="rejected",
                reason="Project is not in GITLAB_ALLOWED_PROJECTS",
            )

        client = self.get_gitlab_client()
        raw_diff, diff_refs = await client.get_mr_diff(safe_project, pr_ref.number)

        analysis, redactions_count, sc_warnings = await self._run_guarded_diff_review(
            raw_diff, context=pr_ref.title
        )
        added_map = build_diff_added_line_map(raw_diff)
        inline_comments, skipped = _map_findings_to_inline_comments(
            analysis.findings, added_map
        )
        summary_body = format_summary_body(
            analysis,
            redactions_count=redactions_count,
            unmapped_count=skipped,
            supply_chain_warnings=sc_warnings,
        )
        publish_result = await client.post_mr_review(
            project_path=safe_project,
            mr_iid=pr_ref.number,
            summary_body=summary_body,
            verdict=analysis.verdict or "COMMENT",
            comments=inline_comments,
            diff_refs=diff_refs,
            skipped_unmapped=skipped,
        )
        logger.info(
            "AUDIT gitlab_mr_review project=%s mr=%d inline=%d skipped=%d score=%d",
            safe_project,
            pr_ref.number,
            publish_result.inline_comments_posted,
            skipped,
            analysis.overall_score,
        )
        return WebhookProcessResult(
            provider=SCMProvider.GITLAB,
            delivery_id=delivery_id,
            status="processed",
            review_score=analysis.overall_score,
            verdict=analysis.verdict,
            redactions_count=redactions_count,
            publish_result=publish_result,
        )


_integration_service_instance: Optional[IntegrationService] = None


def get_integration_service() -> IntegrationService:
    global _integration_service_instance
    if _integration_service_instance is None:
        _integration_service_instance = IntegrationService()
    return _integration_service_instance
