"""Parallel Multi-File Review Engine & Security-Preserving Fast-Path Triage.

Uses the hardened shared diff parser (`diff_utils`), enforces `max_files_per_diff`,
forwards sanitized PR context & per-unit PromptGuard flags, prevents doc dilution
of category scores, and never fast-paths executable source micro-patches, deletions,
dependency manifests, CI/CD, IaC, or security-sensitive files.
"""

import asyncio
import logging
import os
import time
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel

from app.core.config import get_settings
from app.reviewer.diff_pruner import DiffPruner
from app.reviewer.diff_utils import extract_added_lines, split_lines_lf, split_unified_diff
from app.reviewer.engine import BaseReviewEngine, canonicalize_review_result, get_review_engine
from app.reviewer.language_detector import LanguageDetector
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    GrowthTip,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer

logger = logging.getLogger(__name__)


class FileDiffUnit(BaseModel):
    filename: str
    diff_content: str
    language: str
    line_count: int
    is_fast_path: bool = False
    fast_path_reason: Optional[str] = None


class BatchReviewEngine:
    """Orchestrates concurrent multi-file reviews and safe fast-path triage."""

    DOC_EXTENSIONS = {".md", ".markdown", ".rst", ".txt", ".adoc", ".docs"}
    SENSITIVE_CONFIG_FILENAMES = {
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "pipfile",
        "cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        ".npmrc",
        ".pypirc",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "makefile",
        "jenkinsfile",
        "claude.md",
        "agents.md",
        ".gitlab-ci.yml",
        "azure-pipelines.yml",
        "bitbucket-pipelines.yml",
    }
    SECURITY_SENSITIVE_SEGMENTS = {
        ".github",
        ".circleci",
        "terraform",
        "k8s",
        "kubernetes",
        "helm",
        "auth",
        "security",
        "crypto",
        "billing",
        "payment",
        "payments",
        "rbac",
        "iam",
        "oauth",
        "jwt",
        "session",
        "sessions",
        "middleware",
    }

    RISK_KEYWORDS = (
        "eval",
        "exec",
        "password",
        "passwd",
        "token",
        "key",
        "secret",
        "auth",
        "admin",
        "delete",
        "sql",
        "select",
        "insert",
        "update",
        "drop",
        "query",
        "cursor",
        "subprocess",
        "os.system",
        "os.popen",
        "os.remove",
        "importlib",
        "getattr",
        "pickle",
        "yaml.load",
        "marshal",
        "chmod",
        "chown",
        "cors",
        "allow_origins",
        "verify=false",
        "shell=true",
        "tls",
        "debug",
        "innerhtml",
        "dangerouslysetinnerhtml",
        "redirect",
        "ssrf",
        "curl",
        "wget",
        "bash",
        "sh -c",
        "md5",
        "sha1",
        "random",
        "mktemp",
        "privileged",
        "hostnetwork",
        "postinstall",
        "preinstall",
        "install",
        "run:",
        "script:",
        "permissions:",
        "id-token",
    )

    def __init__(
        self,
        engine: Optional[BaseReviewEngine] = None,
        max_concurrency: int = 5,
        max_files_per_diff: Optional[int] = None,
    ) -> None:
        self.engine = engine or get_review_engine()
        self.max_concurrency = max(1, int(max_concurrency))
        self.max_files_per_diff = (
            max(1, int(max_files_per_diff))
            if max_files_per_diff is not None
            else get_settings().max_files_per_diff
        )
        self.pruner = DiffPruner()
        self._lang_detector = LanguageDetector()
        self._sanitizer = CodeSanitizer()

    def detect_language(self, filename: str) -> str:
        """Determines programming language using the canonical LanguageDetector."""
        lang = self._lang_detector.detect_from_filename(filename)
        if lang:
            return lang
        _, ext = os.path.splitext(filename.lower())
        if ext in self.DOC_EXTENSIONS:
            return "markdown" if ext in (".md", ".markdown") else "text"
        return "text"

    def _is_security_sensitive_path(self, fname_lower: str) -> bool:
        path_obj = PurePosixPath(fname_lower)
        basename = path_obj.name
        if basename in self.SENSITIVE_CONFIG_FILENAMES:
            return True
        if basename.startswith(("requirements", "dockerfile", "docker-compose", ".env")):
            return True
        if any(basename.endswith(suf) for suf in (".tf", ".tfvars", ".hcl")):
            return True
        for part in path_obj.parts:
            stem = os.path.splitext(part)[0]
            if part in self.SECURITY_SENSITIVE_SEGMENTS or stem in self.SECURITY_SENSITIVE_SEGMENTS:
                return True
        return False

    def classify_file_unit(
        self,
        filename: str,
        content: str,
        *,
        is_symlink: bool = False,
        is_binary: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Only fast-paths pure documentation and non-sensitive additive lightweight config edits."""
        if is_symlink or is_binary:
            return False, None
        fname_lower = filename.strip().replace("\\", "/").lower()
        basename = PurePosixPath(fname_lower).name
        _, ext = os.path.splitext(fname_lower)

        if self._is_security_sensitive_path(fname_lower) or basename in (
            ".yarnrc.yml",
            "composer.json",
            "compose.yaml",
            "compose.yml",
            "gemini.md",
            "copilot-instructions.md",
        ):
            return False, None
        if basename.endswith(".tf.json"):
            return False, None

        lines = split_lines_lf(content)
        added_lines = extract_added_lines(lines)
        removed_lines = [
            ln[1:]
            for ln in lines
            if ln.startswith("-") and not ln.startswith(("--- a/", "--- /dev/null"))
        ]
        # Never fast-path deletions of config/policy lines
        if removed_lines:
            return False, None
        raw_changed_lower = " ".join(added_lines + removed_lines).lower()
        if any(kw in raw_changed_lower for kw in self.RISK_KEYWORDS):
            return False, None

        # 1. Pure documentation fast-path (excluding agent instruction files checked above)
        if ext in self.DOC_EXTENSIONS:
            return True, f"Documentation file ({ext})"

        # 2. Non-sensitive lightweight config fast-path (manifests/CI/IaC excluded above)
        if ext in {".json", ".yaml", ".yml", ".toml", ".ini"}:
            if len(added_lines) <= 20:
                return True, f"Lightweight configuration edit ({len(added_lines)} lines)"

        # Executable source files (including deletions and micro-patches) ALWAYS receive full review
        return False, None

    def _split_with_warnings(
        self, raw_diff: str, skip_pruning: bool = False
    ) -> Tuple[List[FileDiffUnit], List[str]]:
        if not raw_diff or not raw_diff.strip():
            return [], []

        supply_chain_warnings: List[str] = []
        if skip_pruning:
            clean_diff = raw_diff
        else:
            prune_res = self.pruner.prune_diff(raw_diff)
            supply_chain_warnings = list(prune_res.supply_chain_warnings)
            clean_diff = prune_res.clean_diff if prune_res.pruned_files_count > 0 else raw_diff
            if not clean_diff.strip():
                return [], supply_chain_warnings

        parsed_files = split_unified_diff(clean_diff)
        if not parsed_files:
            fallback_lines = split_lines_lf(clean_diff)
            detected = self._lang_detector.detect(clean_diff).detected_language
            fcontent = "\n".join(fallback_lines)
            return [
                FileDiffUnit(
                    filename="unknown.txt",
                    diff_content=fcontent,
                    language=detected,
                    line_count=len(fallback_lines),
                    is_fast_path=False,
                )
            ], supply_chain_warnings

        units: List[FileDiffUnit] = []
        for parsed in parsed_files:
            fname = parsed.display_path or "unknown.txt"
            fcontent = "\n".join(parsed.lines)
            is_fast, reason = self.classify_file_unit(
                fname,
                fcontent,
                is_symlink=parsed.is_symlink,
                is_binary=parsed.is_binary,
            )
            units.append(
                FileDiffUnit(
                    filename=fname,
                    diff_content=fcontent,
                    language=self.detect_language(fname),
                    line_count=len(parsed.lines),
                    is_fast_path=is_fast,
                    fast_path_reason=reason,
                )
            )
        return units, supply_chain_warnings

    def split_diff_into_units(
        self, raw_diff: str, skip_pruning: bool = False
    ) -> List[FileDiffUnit]:
        """Parses a multi-file unified git diff into individual FileDiffUnits."""
        units, _ = self._split_with_warnings(raw_diff, skip_pruning=skip_pruning)
        return units

    async def _evaluate_fast_path(self, unit: FileDiffUnit) -> ReviewAnalysisResult:
        """Deterministic fast local heuristic evaluation for docs and lightweight config."""
        start_time = time.time()
        findings: List[ReviewFinding] = []
        lines = split_lines_lf(unit.diff_content)

        if unit.language == "markdown":
            for idx, line in enumerate(lines, start=1):
                if line.startswith("+") and not line.startswith(("+++ b/", "+++ /dev/null")):
                    stripped = line[1:].strip()
                    if "[" in stripped and "](" in stripped and "]()" in stripped:
                        findings.append(
                            ReviewFinding(
                                category=FindingCategory.MAINTAINABILITY,
                                severity=FindingSeverity.LOW,
                                title="Empty Markdown Link Target",
                                description="Markdown hyperlink contains an empty URL destination.",
                                line_start=idx,
                                suggested_fix=None,
                                fix_explanation="Provide the intended destination URL inside the parentheses.",
                                rule_id="DOC-001",
                            )
                        )

        safe_name = self._sanitizer.sanitize_metadata(unit.filename) or unit.filename
        latency_ms = (time.time() - start_time) * 1000
        overall_score = 98 if not findings else 88

        return ReviewAnalysisResult(
            overall_score=overall_score,
            summary=f"Fast-path heuristic evaluation completed for {safe_name} ({unit.fast_path_reason or 'Lightweight edit'}).",
            category_scores={
                "bugs": 100,
                "architecture": 95,
                "security": 100,
                "performance": 100,
                "maintainability": 95,
            },
            findings=findings,
            growth_tips=[],
            model_used="fast-path-heuristic-engine",
            evaluation_latency_ms=round(latency_ms, 2),
            total_files_reviewed=1,
            fast_path_files_count=1,
            parallel_speedup_factor=1.0,
        )

    async def review_file_unit(
        self,
        unit: FileDiffUnit,
        semaphore: asyncio.Semaphore,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        context: Optional[str] = None,
        model: Optional[str] = None,
    ) -> ReviewAnalysisResult:
        """Evaluates a single file diff unit with per-file PromptGuard and concurrency control."""
        if unit.is_fast_path:
            return await self._evaluate_fast_path(unit)

        safe_name = self._sanitizer.sanitize_metadata(unit.filename) or "file"
        safe_ctx = self._sanitizer.sanitize_metadata(context) if context else None

        async with semaphore:
            unit_guard = PromptGuard()
            wrapped_unit = unit_guard.inspect_and_wrap(
                code=unit.diff_content,
                language=unit.language,
                context=f"{safe_name}\n{safe_ctx or ''}".strip(),
            )

            # High-risk injection (>= 0.9) blocks the LLM call and returns a warning finding
            if wrapped_unit.risk_score >= 0.9:
                return canonicalize_review_result(
                    ReviewAnalysisResult(
                        overall_score=40,
                        summary=f"[{safe_name}] Automated AI call blocked due to high-risk prompt injection pattern.",
                        verdict="REQUEST_CHANGES",
                        findings=[
                            ReviewFinding(
                                category=FindingCategory.SECURITY,
                                severity=FindingSeverity.HIGH,
                                title=f"[{safe_name}] Prompt Injection Pattern Blocked",
                                description=f"Flags detected: {', '.join(wrapped_unit.flags)}. Manual review required.",
                                rule_id="SEC-PROMPT-GUARD-001",
                            )
                        ],
                        model_used="prompt-guard-blocked",
                        is_fallback=True,
                    )
                )

            if model is not None:
                res = await self.engine.analyze(
                    code=wrapped_unit.secured_prompt,
                    language=unit.language,
                    filename=safe_name,
                    context=wrapped_unit.sanitized_context or None,
                    rules=rules,
                    min_severity=min_severity,
                    model=model,
                )
            else:
                res = await self.engine.analyze(
                    code=wrapped_unit.secured_prompt,
                    language=unit.language,
                    filename=safe_name,
                    context=wrapped_unit.sanitized_context or None,
                    rules=rules,
                    min_severity=min_severity,
                )

            if not wrapped_unit.is_safe and wrapped_unit.flags:
                res.findings.append(
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        title=f"[{safe_name}] Potential Prompt Injection Pattern Detected",
                        description=f"Suspicious pattern flags: {', '.join(wrapped_unit.flags)}.",
                        rule_id="SEC-PROMPT-GUARD-002",
                    )
                )

            for f in res.findings:
                if safe_name and not f.title.startswith(f"[{safe_name}]"):
                    f.title = f"[{safe_name}] {f.title}"
            for n in res.style_nits:
                if safe_name and not n.title.startswith(f"[{safe_name}]"):
                    n.title = f"[{safe_name}] {n.title}"
            return res

    def aggregate_batch_results(
        self,
        results: List[Tuple[FileDiffUnit, ReviewAnalysisResult]],
        total_wall_time_ms: float,
        extra_findings: Optional[List[ReviewFinding]] = None,
    ) -> ReviewAnalysisResult:
        """Combines per-file reviews without fast-path doc dilution or dropped error flags."""
        if not results:
            return canonicalize_review_result(
                ReviewAnalysisResult(
                    overall_score=100 if not extra_findings else 70,
                    summary="No reviewable files in diff.",
                    category_scores={},
                    findings=list(extra_findings or []),
                    model_used="batch-coordinator",
                    evaluation_latency_ms=0.0,
                )
            )

        if len(results) == 1 and not extra_findings:
            unit, single_res = results[0]
            single_res.total_files_reviewed = 1
            single_res.fast_path_files_count = 1 if unit.is_fast_path else 0
            single_res.parallel_speedup_factor = 1.0
            single_res.evaluation_latency_ms = round(total_wall_time_ms, 2)
            return canonicalize_review_result(single_res)

        all_findings: List[ReviewFinding] = list(extra_findings or [])
        all_style_nits: List[ReviewFinding] = []
        seen_tips = set()
        all_tips: List[GrowthTip] = []
        cumulative_latency_ms = 0.0
        fast_path_count = 0
        any_truncated = False
        any_fallback = False
        truncation_notes: List[str] = []

        for unit, res in results:
            if unit.is_fast_path:
                fast_path_count += 1
            cumulative_latency_ms += res.evaluation_latency_ms
            all_findings.extend(res.findings)
            all_style_nits.extend(res.style_nits)
            if res.is_truncated:
                any_truncated = True
                if res.truncation_warning and res.truncation_warning not in truncation_notes:
                    truncation_notes.append(res.truncation_warning)
            if res.is_fallback:
                any_fallback = True
            for tip in res.growth_tips:
                if tip.topic not in seen_tips:
                    seen_tips.add(tip.topic)
                    all_tips.append(tip)

        # Average both overall AND category scores across non-fast-path files when present
        logic_results = [(u, r) for u, r in results if not u.is_fast_path]
        score_basis = logic_results if logic_results else results

        category_totals: Dict[str, List[int]] = {}
        for _, res in score_basis:
            for cat, val in res.category_scores.items():
                category_totals.setdefault(cat, []).append(val)

        merged_scores = {cat: int(sum(vals) / len(vals)) for cat, vals in category_totals.items()}
        base_scores = [res.overall_score for _, res in score_basis]
        overall_score = int(sum(base_scores) / len(base_scores)) if base_scores else 90

        speedup = (
            round(cumulative_latency_ms / max(total_wall_time_ms, 1.0), 2)
            if cumulative_latency_ms > 0
            else 1.0
        )

        summary = (
            f"Parallel multi-file review completed across {len(results)} files "
            f"({fast_path_count} fast-pathed, {len(all_findings)} issues identified). "
            f"Achieved ~{speedup}x concurrent throughput speedup."
        )

        merged_quick_wins: List[str] = []
        merged_key_risks: List[str] = []
        for _, res in results:
            for qw in res.quick_wins or []:
                if qw not in merged_quick_wins:
                    merged_quick_wins.append(qw)
            for kr in res.key_risks or []:
                if kr not in merged_key_risks:
                    merged_key_risks.append(kr)

        merged_result = ReviewAnalysisResult(
            overall_score=overall_score,
            summary=summary,
            verdict=None,  # canonicalize_review_result sets authoritative verdict & caps
            quick_wins=merged_quick_wins[:5],
            key_risks=merged_key_risks[:5],
            category_scores=merged_scores,
            findings=all_findings,
            style_nits=all_style_nits,
            noise_reduction_applied=(len(all_style_nits) > 0),
            growth_tips=all_tips,
            model_used=f"parallel-batch-coordinator (x{len(results)} files)",
            evaluation_latency_ms=round(total_wall_time_ms, 2),
            total_files_reviewed=len(results),
            fast_path_files_count=fast_path_count,
            parallel_speedup_factor=speedup,
            is_truncated=any_truncated,
            is_fallback=any_fallback,
            truncation_warning=" | ".join(truncation_notes) if truncation_notes else None,
        )
        return canonicalize_review_result(merged_result)

    async def analyze_diff_parallel(
        self,
        raw_diff: str,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        skip_pruning: bool = False,
        context: Optional[str] = None,
        model: Optional[str] = None,
    ) -> ReviewAnalysisResult:
        """Parses, bounds file count, triages, wraps per-file, reviews in parallel, and aggregates."""
        start_time = time.time()
        units, supply_chain_warnings = self._split_with_warnings(
            raw_diff, skip_pruning=skip_pruning
        )

        extra_findings: List[ReviewFinding] = []
        for warn in supply_chain_warnings:
            safe_warn = self._sanitizer.sanitize_metadata(warn) or warn
            extra_findings.append(
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    title="Lockfile Supply-Chain Warning",
                    description=safe_warn,
                    rule_id="SEC-SUPPLY-CHAIN-001",
                )
            )

        if not units:
            return canonicalize_review_result(
                ReviewAnalysisResult(
                    overall_score=100 if not extra_findings else 70,
                    summary="Empty or non-code diff submitted.",
                    findings=extra_findings,
                    evaluation_latency_ms=0.0,
                )
            )

        # Enforce hard max_files_per_diff cap — prioritize executable/security files over docs/fast-path
        if len(units) > self.max_files_per_diff:
            prioritized = sorted(
                enumerate(units),
                key=lambda item: (
                    1 if item[1].is_fast_path else 0,
                    0 if self._is_security_sensitive_path(item[1].filename.lower()) else 1,
                    item[0],
                ),
            )
            kept_idx = {idx for idx, _ in prioritized[: self.max_files_per_diff]}
            kept_units = [u for idx, u in enumerate(units) if idx in kept_idx]
            skipped_units = [u for idx, u in enumerate(units) if idx not in kept_idx]
            skipped_names = [
                self._sanitizer.sanitize_metadata(u.filename) or u.filename for u in skipped_units
            ]
            skipped_exec = any(not u.is_fast_path for u in skipped_units)
            units = kept_units
            extra_findings.append(
                ReviewFinding(
                    category=(
                        FindingCategory.SECURITY
                        if skipped_exec
                        else FindingCategory.MAINTAINABILITY
                    ),
                    severity=FindingSeverity.HIGH if skipped_exec else FindingSeverity.MEDIUM,
                    title="Diff File Limit Reached",
                    description=(
                        f"Only {self.max_files_per_diff} prioritized file(s) were reviewed; "
                        f"{len(skipped_names)} additional file(s) were skipped ({', '.join(skipped_names[:5])})."
                    ),
                    rule_id="SYS-BATCH-LIMIT-001",
                )
            )

        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _run_unit(u: FileDiffUnit) -> Tuple[FileDiffUnit, ReviewAnalysisResult]:
            res = await self.review_file_unit(
                u,
                semaphore,
                rules=rules,
                min_severity=min_severity,
                context=context,
                model=model,
            )
            return u, res

        tasks = [_run_unit(u) for u in units]
        raw_results = await asyncio.gather(*tasks, return_exceptions=True)

        results: List[Tuple[FileDiffUnit, ReviewAnalysisResult]] = []
        for unit, outcome in zip(units, raw_results):
            if isinstance(outcome, BaseException):
                safe_name = (
                    (self._sanitizer.sanitize_metadata(unit.filename) or "file")
                    .replace("\r", " ")
                    .replace("\n", " ")
                )
                logger.error(
                    "Batch review failed for file=%s (%s)", safe_name, type(outcome).__name__
                )
                err_result = ReviewAnalysisResult(
                    overall_score=50,
                    summary=f"Review failure on {safe_name}; manual inspection required.",
                    verdict="REQUEST_CHANGES",
                    findings=[
                        ReviewFinding(
                            category=FindingCategory.SECURITY,
                            severity=FindingSeverity.HIGH,
                            title=f"[{safe_name}] File Review Unavailable",
                            description="An unexpected error prevented automated review of this file. Perform manual review.",
                            rule_id="SYS-BATCH-ERR-001",
                        )
                    ],
                    is_fallback=True,
                    model_used="batch-error-handler",
                )
                results.append((unit, err_result))
            else:
                results.append(outcome)

        total_wall_time_ms = (time.time() - start_time) * 1000
        return self.aggregate_batch_results(
            results, total_wall_time_ms, extra_findings=extra_findings
        )
