"""Deterministic, multi-gate verified patch synthesizer for Agentic Auto-PRs.

Refuses unverified fixes, protected paths (CI workflows, Terraform, secrets),
syntax-breaking replacements, fixes introducing secrets/prompt-injection, and
fixes introducing new CRITICAL/HIGH SAST vulnerabilities.
"""

import ast
import difflib
import json
import posixpath
import re
import textwrap
from typing import Dict, List, Optional, Set, Tuple

from app.autofix.models import AutoPRPlanStep, FilePatch
from app.reviewer.models import FindingSeverity, ReviewFinding
from app.reviewer.sast_scanner import SASTScanner
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer

_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,120}\Z")
_PROTECTED_EXACT_DIRS = {".git", ".github", "terraform", "infra"}
_PROTECTED_FILE_PATTERNS = (
    re.compile(r"^\.env(?:\.|$)", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx|jks|tfvars|tfstate)$", re.IGNORECASE),
    re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)$", re.IGNORECASE),
)
_ALLOWED_VERIFICATION_METHODS = {"ast", "json"}


def validate_safe_patch_path(raw_path: str) -> str:
    """Rejects traversal, absolute paths, backslashes, CI workflows, IaC, and secret files."""
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError("Empty patch file path")
    if "\\" in raw_path or raw_path.startswith("/") or "\x00" in raw_path:
        raise ValueError(f"Unsafe patch path: {raw_path!r}")
    norm = posixpath.normpath(raw_path.strip())
    if norm in (".", "..") or norm.startswith(("../", "/")) or "/../" in norm:
        raise ValueError(f"Path traversal blocked: {raw_path!r}")

    parts = norm.split("/")
    if any(p.lower() in _PROTECTED_EXACT_DIRS for p in parts[:-1]):
        raise ValueError(f"Protected directory blocked from Auto-PR: {norm}")
    basename = parts[-1]
    if any(rx.search(basename) for rx in _PROTECTED_FILE_PATTERNS):
        raise ValueError(f"Protected file blocked from Auto-PR: {norm}")
    return norm


def validate_branch_name(branch: str) -> str:
    if (
        not branch
        or ".." in branch
        or not _SAFE_BRANCH_RE.fullmatch(branch)
        or branch.endswith(("/", ".lock"))
    ):
        raise ValueError("Invalid Git branch name")
    return branch


def _detect_syntax_lang(file_path: str, fallback_lang: str) -> str:
    lower = file_path.lower()
    if lower.endswith(".py"):
        return "python"
    if lower.endswith(".json"):
        return "json"
    return (fallback_lang or "text").lower()


def _verify_syntax(content: str, lang: str) -> Tuple[bool, str]:
    if lang == "python":
        try:
            ast.parse(content)
            return True, "ast"
        except SyntaxError as exc:
            return False, f"Python SyntaxError at line {exc.lineno}: {exc.msg}"
    if lang == "json":
        try:

            def _bad_const(val: str) -> None:
                raise ValueError(f"Invalid JSON constant: {val}")

            json.loads(content, parse_constant=_bad_const)
            return True, "json"
        except ValueError as exc:
            return False, f"JSON parse error: {exc}"
    return False, f"Unsupported strict verification language '{lang}'"


def _apply_line_replacement(
    original_content: str,
    line_start: int,
    line_end: int,
    suggested_fix: str,
) -> str:
    lines = original_content.splitlines(keepends=True)
    if not lines:
        raise ValueError("Target file is empty")
    if line_start < 1 or line_end < line_start or line_start > len(lines):
        raise ValueError(f"Line range {line_start}-{line_end} is out of bounds (1..{len(lines)})")
    end_idx = min(line_end, len(lines))

    # Preserve indentation from the first replaced line if fix is dedented
    orig_line = lines[line_start - 1]
    leading_ws = orig_line[: len(orig_line) - len(orig_line.lstrip(" \t"))]
    fix_body = textwrap.dedent(suggested_fix).strip("\r\n")
    fix_lines = fix_body.splitlines()
    if leading_ws and fix_lines and not fix_lines[0].startswith((" ", "\t")):
        reindented = [(leading_ws + ln if ln.strip() else ln) for ln in fix_lines]
    else:
        reindented = fix_lines

    newline = "\r\n" if orig_line.endswith("\r\n") else "\n"
    replacement_block = [ln + newline for ln in reindented]
    return "".join(lines[: line_start - 1] + replacement_block + lines[end_idx:])


def _high_or_crit_sast_signatures(
    code: str, lang: str, filename: str
) -> Set[Tuple[str, Optional[int]]]:
    res = SASTScanner().scan(code=code, language=lang, filename=filename)
    return {
        (f.rule_id, f.line_number)
        for f in res.findings
        if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
    }


def _extract_target_file(finding: ReviewFinding, default_file: Optional[str]) -> Optional[str]:
    title = finding.title or ""
    if title.startswith("[") and "]" in title:
        candidate = title[1 : title.index("]")].strip()
        if candidate and ("/" in candidate or "." in candidate):
            return candidate
    return default_file


def build_verified_patches(
    *,
    findings: List[ReviewFinding],
    file_contents: Dict[str, str],
    default_filename: Optional[str],
    default_language: str,
    finding_indices: Optional[List[int]] = None,
    max_files: int = 10,
    max_patch_bytes: int = 200_000,
    entropy_threshold: float = 4.5,
) -> Tuple[List[FilePatch], List[Dict[str, str]], List[AutoPRPlanStep], int]:
    """Synthesizes and multi-gate verifies file patches from review findings."""
    steps: List[AutoPRPlanStep] = []
    skipped: List[Dict[str, str]] = []
    grouped: Dict[str, List[ReviewFinding]] = {}

    selected_idx = set(finding_indices) if finding_indices is not None else None
    eligible_count = 0

    for idx, finding in enumerate(findings):
        if selected_idx is not None and idx not in selected_idx:
            continue
        if not finding.suggested_fix:
            skipped.append({"title": finding.title, "reason": "No suggested_fix provided"})
            continue
        if (
            not finding.is_fix_valid
            or (finding.validation_method or "") not in _ALLOWED_VERIFICATION_METHODS
        ):
            skipped.append(
                {
                    "title": finding.title,
                    "reason": "Fix is not AST/JSON syntax-verified; manual review required",
                }
            )
            continue
        if not finding.line_start:
            skipped.append({"title": finding.title, "reason": "Missing line_start anchor"})
            continue

        raw_path = _extract_target_file(finding, default_filename)
        if not raw_path:
            skipped.append(
                {"title": finding.title, "reason": "Could not determine target file path"}
            )
            continue
        try:
            safe_path = validate_safe_patch_path(raw_path)
        except ValueError as exc:
            skipped.append({"title": finding.title, "reason": str(exc)})
            continue

        if safe_path not in file_contents:
            skipped.append(
                {"title": finding.title, "reason": f"Source content unavailable for '{safe_path}'"}
            )
            continue

        grouped.setdefault(safe_path, []).append(finding)
        eligible_count += 1

    steps.append(
        AutoPRPlanStep(
            step="collect_verified_fixes",
            status="passed" if eligible_count > 0 else "skipped",
            detail=f"Selected {eligible_count} AST/JSON-verified fix(es); skipped {len(skipped)} finding(s).",
        )
    )

    if len(grouped) > max_files:
        overflow = sorted(grouped.keys())[max_files:]
        for path in overflow:
            for f in grouped.pop(path):
                skipped.append(
                    {"title": f.title, "reason": f"Exceeded AUTO_PR_MAX_FILES ({max_files})"}
                )

    sanitizer = CodeSanitizer(entropy_threshold=entropy_threshold)
    guard = PromptGuard()
    patches: List[FilePatch] = []
    total_bytes = 0

    for file_path, file_findings in sorted(grouped.items()):
        original = file_contents[file_path]
        lang = _detect_syntax_lang(file_path, default_language)
        orig_secrets = sanitizer.sanitize(original).total_redactions
        orig_sast = _high_or_crit_sast_signatures(original, lang, file_path)

        # Apply hunks bottom-up so earlier line numbers never shift
        ordered = sorted(
            file_findings,
            key=lambda f: (f.line_start or 0, f.line_end or f.line_start or 0),
            reverse=True,
        )
        candidate = original
        applied_rules: List[str] = []
        last_end: Optional[int] = None
        for f in ordered:
            start = f.line_start or 1
            end = f.line_end or start
            if last_end is not None and end >= last_end:
                skipped.append(
                    {"title": f.title, "reason": "Overlapping hunk range with another fix"}
                )
                continue
            try:
                candidate = _apply_line_replacement(candidate, start, end, f.suggested_fix or "")
                last_end = start
                if f.rule_id:
                    applied_rules.append(f.rule_id)
            except ValueError as exc:
                skipped.append({"title": f.title, "reason": str(exc)})

        if candidate == original:
            continue

        # Gate 1: Strict syntax verification on patched file
        syntax_ok, syntax_info = _verify_syntax(candidate, lang)
        if not syntax_ok:
            steps.append(
                AutoPRPlanStep(
                    step=f"syntax_check:{file_path}", status="blocked", detail=syntax_info
                )
            )
            skipped.append(
                {"title": file_path, "reason": f"Post-patch syntax check failed: {syntax_info}"}
            )
            continue

        # Gate 2: DLP + PromptGuard check (must not introduce secrets or injection)
        new_secrets = sanitizer.sanitize(candidate).total_redactions
        if new_secrets > orig_secrets:
            steps.append(
                AutoPRPlanStep(
                    step=f"dlp_check:{file_path}",
                    status="blocked",
                    detail="Proposed patch introduced new secret/PII pattern(s).",
                )
            )
            skipped.append({"title": file_path, "reason": "Patch introduced secret/PII match"})
            continue

        guard_res = guard.inspect_and_wrap(code=candidate, language=lang)
        if not guard_res.is_safe:
            steps.append(
                AutoPRPlanStep(
                    step=f"prompt_guard:{file_path}",
                    status="blocked",
                    detail=f"Proposed patch triggered PromptGuard ({', '.join(guard_res.flags)}).",
                )
            )
            skipped.append({"title": file_path, "reason": "Patch failed PromptGuard check"})
            continue

        # Gate 3: SAST regression check (must not add new CRITICAL/HIGH findings)
        new_sast = _high_or_crit_sast_signatures(candidate, lang, file_path)
        introduced = new_sast - orig_sast
        if introduced:
            rule_names = ", ".join(sorted({r for r, _ in introduced}))
            steps.append(
                AutoPRPlanStep(
                    step=f"sast_regression:{file_path}",
                    status="blocked",
                    detail=f"Patch introduced new HIGH/CRITICAL SAST issue(s): {rule_names}.",
                )
            )
            skipped.append(
                {"title": file_path, "reason": f"Patch introduced SAST regression: {rule_names}"}
            )
            continue

        diff_lines = list(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                candidate.splitlines(keepends=True),
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
            )
        )
        unified_diff = "".join(diff_lines)
        diff_bytes = len(unified_diff.encode("utf-8"))
        if total_bytes + diff_bytes > max_patch_bytes:
            skipped.append(
                {
                    "title": file_path,
                    "reason": f"Exceeded AUTO_PR_MAX_PATCH_BYTES ({max_patch_bytes})",
                }
            )
            continue

        lines_changed = sum(
            1
            for ln in diff_lines
            if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))
        )
        total_bytes += diff_bytes
        patches.append(
            FilePatch(
                file_path=file_path,
                original_content=original,
                patched_content=candidate,
                unified_diff=unified_diff,
                applied_rule_ids=sorted(set(applied_rules)),
                verification_method=syntax_info,
                lines_changed=lines_changed,
            )
        )
        steps.append(
            AutoPRPlanStep(
                step=f"verified:{file_path}",
                status="passed",
                detail=f"Passed {syntax_info} syntax, DLP, PromptGuard, and SAST regression gates ({lines_changed} lines changed).",
            )
        )

    return patches, skipped, steps, total_bytes
