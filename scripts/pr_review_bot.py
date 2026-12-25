#!/usr/bin/env python3
"""Automated Pull Request and Pre-Push Code Review Bot.

Analyzes Git diffs using the deployed Intelligent Code Reviewer service or offline
local security scanner, sanitizes diffs client-side before network transfer, and
safely formats Markdown PR comments.
"""

import argparse
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import httpx  # noqa: E402

from app.reviewer.blast_radius import BlastRadiusScorer  # noqa: E402
from app.reviewer.diff_pruner import DiffPruner  # noqa: E402
from app.reviewer.diff_utils import split_lines_lf  # noqa: E402
from app.reviewer.language_detector import LanguageDetector  # noqa: E402
from app.reviewer.mcp_scanner import MCPAgentSecurityScanner  # noqa: E402
from app.reviewer.slop_detector import AISlopDetector  # noqa: E402
from app.security.sanitizer import CodeSanitizer  # noqa: E402

_PROPRIETARY_BLOCK_RE = re.compile(
    r"(?is)(?:(?:#|//)\s*PROPRIETARY_BEGIN\b.*?)(?:(?:#|//)\s*PROPRIETARY_END\b|\Z)"
)


def redact_client_payload(text: str) -> tuple:
    """Scrubs secrets, .env keys, tokens, and PROPRIETARY_BEGIN..END blocks locally before egress."""
    prop_count = 0

    def _mask_prop(_match: re.Match) -> str:
        nonlocal prop_count
        prop_count += 1
        return f"# <REDACTED_PROPRIETARY_BLOCK:{prop_count}>"

    without_prop = _PROPRIETARY_BLOCK_RE.sub(_mask_prop, text or "")
    san_res = CodeSanitizer().sanitize(without_prop)
    return san_res.sanitized_code, san_res.total_redactions + prop_count


_MAX_GITHUB_COMMENT_CHARS = 65_536
_GH_COMMENTS_PATH_RE = re.compile(r"^/repos/[^/]+/[^/]+/issues/\d+/comments\Z")
_BACKTICK_RUN_RE = re.compile(r"`+")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_UNSAFE_EXEC_CALL_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:eval|exec)\s*\(")


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_url(
    raw_url: Optional[str],
    *,
    require_https: bool = False,
    allowed_hosts: Optional[Set[str]] = None,
) -> Optional[str]:
    if not raw_url or not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    parsed = urlparse(candidate)
    allowed_schemes = ("https",) if require_https else ("https", "http")
    if parsed.scheme.lower() not in allowed_schemes or not parsed.hostname:
        return None
    if allowed_hosts and parsed.hostname.lower() not in allowed_hosts:
        return None
    return candidate


def _safe_md_link_url(raw_url: Optional[str]) -> Optional[str]:
    safe = _safe_url(raw_url, require_https=True)
    if not safe:
        return None
    cleaned = safe.replace("\r", "").replace("\n", "")
    return cleaned.replace(" ", "%20").replace("(", "%28").replace(")", "%29")


def _escape_md_text(value: Any) -> str:
    return html.escape(str(value or ""), quote=True).replace("```", "'''")


def _escape_md_single_line(value: Any) -> str:
    return _escape_md_text(str(value or "").replace("\r", " ").replace("\n", " "))


def _escape_inline_code(value: Any) -> str:
    return str(value or "").replace("\r", " ").replace("\n", " ").replace("`", "'")


def _safe_code_fence(text: str) -> str:
    # Use strictly more backticks than the longest contiguous run in text
    cleaned = str(text or "")
    runs = [len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(cleaned)]
    fence = "`" * max(3, (max(runs) + 1) if runs else 3)
    return f"{fence}text\n{cleaned}\n{fence}"


def _truncate_comment(body: str, limit: int = _MAX_GITHUB_COMMENT_CHARS) -> str:
    if len(body) <= limit:
        return body
    suffix = "\n\n---\n*Report truncated to fit GitHub's 65,536-character PR comment limit.*"
    return body[: max(0, limit - len(suffix))] + suffix


def _is_loopback_http(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() in (
        "localhost",
        "127.0.0.1",
        "::1",
    )


def get_git_diff(base_ref: Optional[str] = None, staged_only: bool = False) -> str:
    """Retrieves Git diff safely using '--' option terminator and UTF-8 replacement."""
    cmd = ["git", "diff"]
    if staged_only:
        cmd.append("--cached")
    elif base_ref:
        safe_ref = base_ref.strip()
        if safe_ref.startswith("-"):
            sys.stderr.write("Warning: Rejected invalid base_ref starting with '-'.\n")
            return ""
        cmd.extend([f"{safe_ref}...HEAD"])
    else:
        try:
            upstream = subprocess.check_output(
                ["git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
                text=True,
                encoding="utf-8",
                errors="replace",
                stderr=subprocess.DEVNULL,
            ).strip()
            cmd.extend([f"{upstream}..HEAD"])
        except Exception:
            has_parent = (
                subprocess.run(
                    ["git", "rev-parse", "--verify", "HEAD~1"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ).returncode
                == 0
            )
            if has_parent:
                cmd.extend(["HEAD~1..HEAD"])
            else:
                # Initial commit fallback
                cmd = ["git", "show", "--format=", "HEAD"]

    cmd.append("--")
    try:
        diff_output = subprocess.check_output(
            cmd,
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.PIPE,
        )
        return diff_output.strip()
    except subprocess.CalledProcessError as e:
        sys.stderr.write(f"Warning: Failed to execute git diff: {e.stderr}\n")
        return ""


def detect_language_from_diff(diff_text: str) -> str:
    detector = LanguageDetector()
    hint_filename = None
    for line in split_lines_lf(diff_text):
        if line.startswith("+++ b/"):
            hint_filename = line[6:].strip()
            break
    return detector.detect(diff_text, filename=hint_filename).detected_language


def analyze_diff_remotely(
    service_url: str,
    diff_text: str,
    language: str,
    repo_name: str,
    auth_token: Optional[str] = None,
    timeout: float = 30.0,
    model_inversion: bool = False,
    author_model: Optional[str] = None,
    tier1_only: bool = False,
    compress_context: bool = True,
    quiet_mode: bool = True,
) -> Optional[Dict[str, Any]]:
    """Sanitizes diff & proprietary blocks client-side before calling the deployed service."""
    safe_base_url = _safe_url(service_url)
    if not safe_base_url:
        sys.stderr.write("Warning: Invalid REVIEWER_SERVICE_URL; falling back to local mode.\n")
        return None

    token = auth_token or os.environ.get("REVIEWER_AUTH_TOKEN")
    if urlparse(safe_base_url).scheme.lower() != "https" and not _is_loopback_http(safe_base_url):
        sys.stderr.write(
            "Warning: Refusing plaintext HTTP REVIEWER_SERVICE_URL for non-loopback host; falling back to local mode.\n"
        )
        return None

    # Pre-flight client-side secret/.env/proprietary scrubbing before bytes leave workstation
    scrubbed_diff, _ = redact_client_payload(diff_text)

    endpoint = f"{safe_base_url.rstrip('/')}/api/v1/review/submit"
    payload = {
        "code": scrubbed_diff,
        "language": language,
        "filename": "pull_request.diff",
        "repo_name": repo_name,
        "model_inversion": model_inversion,
        "author_model": author_model,
        "tier1_only": tier1_only,
        "compress_context": compress_context,
        "quiet_mode": quiet_mode,
    }
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, json=payload, headers=headers)
            if resp.status_code == 201:
                return resp.json()
            sys.stderr.write(f"Remote review returned HTTP {resp.status_code}\n")
            return None
    except Exception as e:
        sys.stderr.write(f"Could not reach remote review service ({type(e).__name__})\n")
        return None


def analyze_diff_locally(diff_text: str, language: str) -> Dict[str, Any]:
    """Offline analyzer scanning ONLY added lines in diffs so secret-removal PRs pass."""
    sanitizer = CodeSanitizer()
    lines = split_lines_lf(diff_text)
    has_diff_markers = any(ln.startswith(("diff --git ", "@@ ", "+++ ", "--- ")) for ln in lines)

    added_entries: List[tuple] = []
    if has_diff_markers:
        in_hunk = False
        new_line_no = 0
        for line in lines:
            hunk_match = _HUNK_HEADER_RE.match(line)
            if hunk_match:
                in_hunk = True
                new_line_no = int(hunk_match.group(1))
                continue
            if line.startswith("diff --git "):
                in_hunk = False
                new_line_no = 0
                continue
            if not in_hunk and line.startswith(("+++ ", "--- ")):
                continue
            if line.startswith("+"):
                if not in_hunk and line.startswith(("+++ b/", "+++ /dev/null")):
                    continue
                target_line = new_line_no if in_hunk and new_line_no > 0 else len(added_entries) + 1
                added_entries.append((target_line, line[1:]))
                if in_hunk:
                    new_line_no += 1
            elif in_hunk and not line.startswith(("-", "\\")):
                new_line_no += 1
    else:
        added_entries = [(idx, line) for idx, line in enumerate(lines, start=1)]

    added_text = "\n".join(text for _, text in added_entries)
    sanitized_res = sanitizer.sanitize(added_text)
    redactions = sanitized_res.redactions

    findings = []
    for r in redactions:
        mapped_line = (
            added_entries[r.line_number - 1][0]
            if r.line_number and 1 <= r.line_number <= len(added_entries)
            else r.line_number
        )
        findings.append(
            {
                "category": "security",
                "severity": "critical",
                "title": f"Sensitive {r.secret_type} Detected",
                "description": (
                    f"Added diff line contains sensitive {r.secret_type} at line {mapped_line}. "
                    "Secret was masked to prevent leakage."
                ),
                "suggested_fix": "# Store credentials in Secret Manager, never in source code.",
                "line_start": mapped_line,
            }
        )

    for line_no, raw_code in added_entries:
        code_line = raw_code.strip()
        if code_line.startswith(("#", "//", "/*", "*")):
            continue
        if _UNSAFE_EXEC_CALL_RE.search(code_line):
            findings.append(
                {
                    "category": "security",
                    "severity": "high",
                    "title": "Arbitrary Code Execution Risk",
                    "description": "Dynamic execution via eval() or exec() detected in added lines.",
                    "suggested_fix": "Use safe parsing (e.g. ast.literal_eval or json.loads).",
                    "line_start": line_no,
                }
            )

    # Zero-cost Tier-1 local analyzers: MCP/Agentic security, AI slop, and Blast-Radius scoring
    mcp_res = MCPAgentSecurityScanner().scan(added_text)
    for mf in mcp_res.findings:
        findings.append(
            {
                "category": "security",
                "severity": mf.severity.value,
                "title": mf.title,
                "description": mf.description,
                "suggested_fix": mf.suggested_fix,
                "line_start": mf.line_start,
                "rule_id": mf.rule_id,
            }
        )
    slop_res = AISlopDetector().detect(added_text, language=language)
    style_nits = []
    for sf in slop_res.findings:
        item = {
            "category": "maintainability",
            "severity": sf.severity.value,
            "title": sf.title,
            "description": sf.description,
            "suggested_fix": sf.suggested_fix,
            "line_start": sf.line_start,
            "rule_id": sf.rule_id,
        }
        if sf.severity.value in ("info", "low"):
            style_nits.append(item)
        else:
            findings.append(item)
    blast_res = BlastRadiusScorer().score(diff_text)

    has_critical = any(f["severity"] == "critical" for f in findings)
    overall_score = 45 if has_critical else 90 if not findings else 70

    return {
        "review_id": "local-ci-eval",
        "redactions_count": len(redactions),
        "redactions": [
            {
                "secret_type": r.secret_type,
                "line_number": (
                    added_entries[r.line_number - 1][0]
                    if r.line_number and 1 <= r.line_number <= len(added_entries)
                    else r.line_number
                ),
            }
            for r in redactions
        ],
        "blast_radius_summary": blast_res.model_dump(),
        "analysis": {
            "overall_score": overall_score,
            "summary": "Automated local security and quality check completed (added lines only).",
            "findings": findings,
            "style_nits": style_nits,
            "growth_tips": [
                {
                    "topic": "Zero Secret Commits",
                    "advice": "Use pre-commit hooks or Secret Manager to keep credentials out of version control.",
                    "learning_resource": "https://cloud.google.com/secret-manager/docs",
                }
            ],
            "model_used": "local-security-analyzer",
        },
    }


def format_markdown_pr_comment(review_data: Dict[str, Any]) -> str:
    """Formats review findings as escaped, injection-safe GitHub PR Markdown."""
    analysis = review_data.get("analysis") or {}
    score = max(0, min(100, _safe_int(analysis.get("overall_score"), 0)))
    findings = analysis.get("findings") or []
    redactions_count = max(0, _safe_int(review_data.get("redactions_count"), 0))
    model_used = _escape_inline_code(analysis.get("model_used", "intelligent-code-reviewer"))

    status_icon = "🟢" if score >= 85 else "🟡" if score >= 70 else "🔴"
    status_label = (
        "Advisory: High Quality (Human Review Required)"
        if score >= 85
        else "Needs Improvements" if score >= 70 else "Blocked (Critical Issues)"
    )

    md = [
        "## 🤖 Code Sarathi Review Report",
        "",
        f"**Quality Score:** {status_icon} **`{score}/100`** ({status_label})  ",
        f"**Engine:** `{model_used}`",
        "",
    ]

    if redactions_count > 0:
        md.extend(
            [
                "> [!CAUTION]",
                f"> **Pre-LLM Data Leak Prevention Alert:** Detected and masked **{redactions_count} sensitive credentials** before external evaluation.",
                "",
            ]
        )

    if analysis.get("is_truncated"):
        md.extend(
            [
                "> [!WARNING]",
                "> **Truncated Analysis Warning:** Upstream response reached token limits and may be incomplete.",
                "",
            ]
        )

    pruning = review_data.get("pruning_summary") or {}
    if isinstance(pruning, dict) and _safe_int(pruning.get("pruned_files_count"), 0) > 0:
        p_count = _safe_int(pruning.get("pruned_files_count"), 0)
        p_pct = _safe_float(pruning.get("reduction_percentage"), 0.0)
        p_tokens = _safe_int(pruning.get("tokens_saved_estimate"), 0)
        md.extend(
            [
                "> [!NOTE]",
                f"> **⚡ Token & Cost Optimizer:** Automatically pruned **{p_count} generated/lockfiles** ({p_pct}% diff reduction, saved ~{p_tokens:,} tokens).",
                "",
            ]
        )

    supply_chain_warnings = (
        pruning.get("supply_chain_warnings") if isinstance(pruning, dict) else None
    ) or []
    if supply_chain_warnings:
        md.extend(
            [
                "> [!WARNING]",
                f"> **Lockfile Supply-Chain Warnings ({len(supply_chain_warnings)}):**",
            ]
        )
        for w in supply_chain_warnings[:10]:
            md.append(f"> - {_escape_md_text(w)}")
        md.append("")

    files_reviewed = _safe_int(analysis.get("total_files_reviewed"), 1)
    speedup = _safe_float(analysis.get("parallel_speedup_factor"), 1.0)
    fast_path_files = _safe_int(analysis.get("fast_path_files_count"), 0)
    if files_reviewed > 1:
        md.extend(
            [
                "> [!TIP]",
                f"> **⚡ Parallel Review & Fast-Path Triage:** Evaluated **{files_reviewed} files concurrently** ({fast_path_files} fast-pathed) achieving **~{speedup}x throughput speedup** over sequential review.",
                "",
            ]
        )

    summary = _escape_md_text(analysis.get("summary", "Analysis completed."))
    blast = review_data.get("blast_radius_summary") or {}
    if isinstance(blast, dict) and blast.get("risk_level"):
        md.append(
            f"**Merge Risk (Blast Radius):** `{_escape_inline_code(blast.get('risk_level'))}` "
            f"(`{_safe_int(blast.get('risk_score'), 0)}/100`) — "
            f"Routing: `{_escape_inline_code(blast.get('routing_recommendation', 'standard_review'))}`"
        )
        md.append("")
    md.extend(["### 📋 Summary", summary, ""])

    if findings:
        md.extend([f"### 🔍 Detailed Findings ({len(findings)})", ""])
        for f in findings:
            sev = _escape_md_single_line(str(f.get("severity", "info")).upper())
            title = _escape_md_single_line(f.get("title", "Notice"))
            desc = _escape_md_text(f.get("description", ""))
            fix = f.get("suggested_fix")
            line = f.get("line_start")
            loc_str = (
                f" `Line {int(line)}`"
                if isinstance(line, int) and not isinstance(line, bool)
                else ""
            )

            badge = "🚨" if sev == "CRITICAL" else "⚠️" if sev in ("HIGH", "MEDIUM") else "ℹ️"
            md.append(f"#### {badge} [{sev}] {title}{loc_str}")
            md.append(desc)
            if fix:
                md.append("")
                md.append(_safe_code_fence(fix))
            md.append("")
    else:
        md.extend(
            [
                "### ✅ No Critical Defects Found",
                "This change adheres to automated code quality and security checks. Human review is still required before merging.",
                "",
            ]
        )

    style_nits = analysis.get("style_nits") or []
    if style_nits:
        md.extend(
            [
                "<details>",
                f"<summary>🎨 <b>Style & Minor Suggestions ({len(style_nits)})</b> — Non-blocking</summary>",
                "",
            ]
        )
        for nit in style_nits:
            title = _escape_md_single_line(nit.get("title", "Style recommendation"))
            desc = _escape_md_single_line(nit.get("description", ""))
            fix = nit.get("suggested_fix")
            line = nit.get("line_start")
            loc_str = (
                f" `Line {int(line)}`"
                if isinstance(line, int) and not isinstance(line, bool)
                else ""
            )
            md.append(f"- **{title}**{loc_str}: {desc}")
            if fix:
                md.append(f"  - *Suggested adjustment:* `{_escape_inline_code(str(fix).strip())}`")
        md.extend(["", "</details>", ""])

    growth_tips = analysis.get("growth_tips") or []
    if growth_tips:
        md.append("### 💡 Developer Growth & Best Practices")
        for tip in growth_tips:
            topic = _escape_md_single_line(tip.get("topic", "Best Practice"))
            advice = _escape_md_single_line(tip.get("advice", ""))
            safe_link = _safe_md_link_url(tip.get("learning_resource"))
            link_md = f" ([Reference Guide]({safe_link}))" if safe_link else ""
            md.append(f"- **{topic}**: {advice}{link_md}")
        md.append("")

    md.append("---")
    md.append(
        "*Automated advisory report generated by Code Sarathi. Always perform human peer review.*"
    )
    return _truncate_comment("\n".join(md))


def post_github_pr_comment(comment_body: str) -> bool:
    github_token = os.environ.get("GITHUB_TOKEN")
    event_path = os.environ.get("GITHUB_EVENT_PATH")

    if not github_token or not event_path or not os.path.exists(event_path):
        return False

    try:
        with open(event_path, "r", encoding="utf-8") as f:
            event_data = json.load(f)

        raw_url = event_data.get("pull_request", {}).get("comments_url")
        comments_url = _safe_url(
            raw_url,
            require_https=True,
            allowed_hosts={"api.github.com"},
        )
        if not comments_url:
            sys.stderr.write("Warning: Rejected non-GitHub comments_url in GITHUB_EVENT_PATH.\n")
            return False
        if not _GH_COMMENTS_PATH_RE.fullmatch(urlparse(comments_url).path):
            sys.stderr.write("Warning: Rejected unexpected GitHub comments_url path.\n")
            return False

        headers = {
            "Authorization": f"Bearer {github_token}",
            "Accept": "application/vnd.github.v3+json",
        }
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(
                comments_url,
                json={"body": _truncate_comment(comment_body)},
                headers=headers,
            )
            return resp.status_code == 201
    except Exception as e:
        sys.stderr.write(f"Warning: Failed to post GitHub PR comment ({type(e).__name__})\n")
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Automated Intelligent Code Reviewer Bot")
    parser.add_argument(
        "--mode",
        choices=["pr", "pre-push", "pre-commit", "local"],
        default="local",
        help="Review trigger mode",
    )
    parser.add_argument(
        "--base-ref", default="origin/main", help="Base git reference to diff against in PR mode"
    )
    parser.add_argument(
        "--service-url",
        default=os.environ.get("REVIEWER_SERVICE_URL", ""),
        help="Deployed Code Sarathi service URL",
    )
    parser.add_argument(
        "--fail-on-critical",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Exit non-zero if critical findings are found",
    )
    parser.add_argument(
        "--model-inversion",
        action="store_true",
        help="Route remote review to a different model family than the authoring model",
    )
    parser.add_argument(
        "--author-model",
        default="",
        help="Optional author model hint (claude, gpt, gemini, auto)",
    )
    parser.add_argument(
        "--tier1-only",
        action="store_true",
        help="Run zero-cost deterministic analyzers only without calling an LLM",
    )
    parser.add_argument(
        "--dry-run-payload",
        action="store_true",
        help="Print the locally redacted payload and exit without making any network call",
    )
    args = parser.parse_args()

    # pre-commit scans staged changes; pre-push scans outgoing commits vs upstream/base
    staged = args.mode == "pre-commit"
    base_ref = args.base_ref if args.mode == "pr" else None
    diff_text = get_git_diff(base_ref=base_ref, staged_only=staged)
    if not diff_text:
        print("ℹ️ No code changes detected in diff. Skipping review.")
        return 0

    pruner = DiffPruner()
    pruned_res = pruner.prune_diff(diff_text)
    diff_to_analyze = pruned_res.clean_diff if pruned_res.clean_diff else ""
    if not diff_to_analyze and not pruned_res.supply_chain_warnings:
        print("ℹ️ All modified files were excluded as generated/lockfile/asset files.")
        return 0

    local_pruning_summary = (
        {
            "pruned_files_count": pruned_res.pruned_files_count,
            "reviewed_files_count": pruned_res.reviewed_files_count,
            "tokens_saved_estimate": pruned_res.estimated_tokens_saved,
            "reduction_percentage": pruned_res.reduction_percentage,
            "supply_chain_warnings": pruned_res.supply_chain_warnings,
        }
        if pruned_res.pruned_files_count > 0
        else None
    )

    language = detect_language_from_diff(diff_to_analyze) if diff_to_analyze else "text"
    repo_name = os.environ.get("GITHUB_REPOSITORY", "intelligent-code-reviewer")
    print(
        f"🔍 Analyzing diff ({diff_to_analyze.count(chr(10)) + 1 if diff_to_analyze else 0} lines, detected {language})..."
    )

    if args.dry_run_payload:
        scrubbed_preview, total_redacted = redact_client_payload(diff_to_analyze)
        print(f"🔒 Pre-flight local redaction removed {total_redacted} secret/proprietary item(s):")
        print(scrubbed_preview)
        return 0

    review_data = None
    if args.service_url and diff_to_analyze and not args.tier1_only:
        review_data = analyze_diff_remotely(
            args.service_url,
            diff_to_analyze,
            language,
            repo_name,
            model_inversion=args.model_inversion,
            author_model=args.author_model or None,
            tier1_only=args.tier1_only,
        )
    if not review_data:
        review_data = (
            analyze_diff_locally(diff_to_analyze, language)
            if diff_to_analyze
            else {
                "review_id": "local-supply-chain-only",
                "redactions_count": 0,
                "analysis": {
                    "overall_score": 65 if pruned_res.supply_chain_warnings else 100,
                    "summary": "All files were excluded as generated/lockfile/asset files.",
                    "findings": [
                        {
                            "category": "security",
                            "severity": "high",
                            "title": "Lockfile Supply-Chain Warning",
                            "description": warn,
                        }
                        for warn in pruned_res.supply_chain_warnings
                    ],
                    "model_used": "diff-pruner-fast-path",
                },
            }
        )

    if local_pruning_summary:
        existing_ps = review_data.get("pruning_summary")
        if not isinstance(existing_ps, dict):
            review_data["pruning_summary"] = local_pruning_summary
        elif not existing_ps.get("supply_chain_warnings") and pruned_res.supply_chain_warnings:
            existing_ps["supply_chain_warnings"] = pruned_res.supply_chain_warnings

    markdown_comment = format_markdown_pr_comment(review_data)
    print("\n" + markdown_comment + "\n")

    if args.mode == "pr":
        posted = post_github_pr_comment(markdown_comment)
        if posted:
            print("✅ Successfully posted review comment to Pull Request.")

    analysis = review_data.get("analysis") or {}
    findings = analysis.get("findings") or []
    has_critical = any(str(f.get("severity", "")).lower() == "critical" for f in findings)

    if has_critical and args.fail_on_critical:
        sys.stderr.write(
            "❌ Review Quality Gate Failed: Critical security or defect issues detected.\n"
        )
        return 1

    print("✅ Quality Gate Passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
