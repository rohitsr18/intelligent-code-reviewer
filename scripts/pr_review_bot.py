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
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx
from app.reviewer.diff_pruner import DiffPruner
from app.reviewer.language_detector import LanguageDetector
from app.security.sanitizer import CodeSanitizer


def _safe_url(raw_url: Optional[str]) -> Optional[str]:
    if not raw_url:
        return None
    parsed = urlparse(raw_url.strip())
    if parsed.scheme in ("https", "http") and parsed.netloc:
        return raw_url.strip()
    return None


def _escape_md_text(value: Any) -> str:
    return html.escape(str(value or ""), quote=True).replace("```", "'''")


def _safe_code_fence(text: str) -> str:
    # Prevent triple-backtick breakout inside fenced markdown suggestion blocks
    cleaned = str(text or "")
    fence = "````" if "```" in cleaned else "```"
    return f"{fence}suggestion\n{cleaned}\n{fence}"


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
            cmd.extend(["HEAD~1..HEAD"])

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
    return detector.detect(diff_text).detected_language


def analyze_diff_remotely(
    service_url: str,
    diff_text: str,
    language: str,
    repo_name: str,
    auth_token: Optional[str] = None,
    timeout: float = 30.0,
) -> Optional[Dict[str, Any]]:
    """Sanitizes diff client-side before calling the deployed review service."""
    safe_base_url = _safe_url(service_url)
    if not safe_base_url:
        sys.stderr.write("Warning: Invalid REVIEWER_SERVICE_URL; falling back to local mode.\n")
        return None

    # Pre-flight client-side secret/PII scrubbing so raw secrets never leave the CI runner/workstation
    sanitizer = CodeSanitizer()
    scrubbed_diff = sanitizer.sanitize(diff_text).sanitized_code

    endpoint = f"{safe_base_url.rstrip('/')}/api/v1/review/submit"
    payload = {
        "code": scrubbed_diff,
        "language": language,
        "filename": "pull_request.diff",
        "repo_name": repo_name,
    }
    headers = {"Content-Type": "application/json"}
    token = auth_token or os.environ.get("REVIEWER_AUTH_TOKEN")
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
        sys.stderr.write(f"Could not reach remote review service: {e}\n")
        return None


def analyze_diff_locally(diff_text: str, language: str) -> Dict[str, Any]:
    """Offline analyzer when remote service is unconfigured or unreachable."""
    sanitizer = CodeSanitizer()
    sanitized_res = sanitizer.sanitize(diff_text)
    redactions = sanitized_res.redactions

    findings = []
    for r in redactions:
        findings.append({
            "category": "security",
            "severity": "critical",
            "title": f"Sensitive {r.secret_type} Detected",
            "description": f"Diff contains sensitive {r.secret_type} at line {r.line_number}. Secret was masked to prevent leakage.",
            "suggested_fix": "# Store credentials in Secret Manager, never in source code.",
            "line_start": r.line_number,
        })

    for idx, line in enumerate(diff_text.splitlines(), start=1):
        if line.startswith("+") and not line.startswith("+++"):
            code_line = line[1:].strip()
            if "eval(" in code_line or "exec(" in code_line:
                findings.append({
                    "category": "security",
                    "severity": "high",
                    "title": "Arbitrary Code Execution Risk",
                    "description": "Dynamic execution via eval() or exec() detected in added lines.",
                    "suggested_fix": "Use safe parsing (e.g. ast.literal_eval or json.loads).",
                    "line_start": idx,
                })

    has_critical = any(f["severity"] == "critical" for f in findings)
    overall_score = 45 if has_critical else 90 if not findings else 70

    return {
        "review_id": "local-ci-eval",
        "redactions_count": len(redactions),
        "redactions": [{"secret_type": r.secret_type, "line_number": r.line_number} for r in redactions],
        "analysis": {
            "overall_score": overall_score,
            "summary": "Automated local security and quality check completed.",
            "findings": findings,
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
    analysis = review_data.get("analysis", {})
    score = int(analysis.get("overall_score", 0))
    findings = analysis.get("findings", [])
    redactions_count = int(review_data.get("redactions_count", 0))
    model_used = _escape_md_text(analysis.get("model_used", "intelligent-code-reviewer"))

    status_icon = "🟢" if score >= 85 else "🟡" if score >= 70 else "🔴"
    status_label = "Approved / High Quality" if score >= 85 else "Needs Improvements" if score >= 70 else "Blocked (Critical Issues)"

    md = [
        "## 🤖 Code Sarathi Review Report",
        "",
        f"**Quality Score:** {status_icon} **`{score}/100`** ({status_label})  ",
        f"**Engine:** `{model_used}`",
        "",
    ]

    if redactions_count > 0:
        md.extend([
            "> [!CAUTION]",
            f"> **Pre-LLM Data Leak Prevention Alert:** Detected and masked **{redactions_count} sensitive credentials** before external evaluation.",
            "",
        ])

    if analysis.get("is_truncated"):
        md.extend([
            "> [!WARNING]",
            "> **Truncated Analysis Warning:** Upstream response reached token limits and may be incomplete.",
            "",
        ])

    pruning = review_data.get("pruning_summary")
    if pruning and pruning.get("pruned_files_count", 0) > 0:
        p_count = int(pruning.get("pruned_files_count", 0))
        p_pct = float(pruning.get("reduction_percentage", 0.0))
        p_tokens = int(pruning.get("tokens_saved_estimate", 0))
        md.extend([
            "> [!NOTE]",
            f"> **⚡ Token & Cost Optimizer:** Automatically pruned **{p_count} generated/lockfiles** ({p_pct}% diff reduction, saved ~{p_tokens:,} tokens).",
            "",
        ])

    files_reviewed = analysis.get("total_files_reviewed", 1)
    speedup = analysis.get("parallel_speedup_factor", 1.0)
    fast_path_files = analysis.get("fast_path_files_count", 0)
    if files_reviewed and files_reviewed > 1:
        md.extend([
            "> [!TIP]",
            f"> **⚡ Parallel Review & Fast-Path Triage:** Evaluated **{files_reviewed} files concurrently** ({fast_path_files} fast-pathed) achieving **~{speedup}x throughput speedup** over sequential review.",
            "",
        ])

    summary = _escape_md_text(analysis.get("summary", "Analysis completed."))
    md.extend(["### 📋 Summary", summary, ""])

    if findings:
        md.extend([f"### 🔍 Detailed Findings ({len(findings)})", ""])
        for f in findings:
            sev = _escape_md_text(str(f.get("severity", "info")).upper())
            title = _escape_md_text(f.get("title", "Notice"))
            desc = _escape_md_text(f.get("description", ""))
            fix = f.get("suggested_fix")
            line = f.get("line_start")
            loc_str = f" `Line {int(line)}`" if isinstance(line, int) else ""

            badge = "🚨" if sev == "CRITICAL" else "⚠️" if sev in ("HIGH", "MEDIUM") else "ℹ️"
            md.append(f"#### {badge} [{sev}] {title}{loc_str}")
            md.append(desc)
            if fix:
                md.append("")
                md.append(_safe_code_fence(fix))
            md.append("")
    else:
        md.extend([
            "### ✅ No Critical Defects Found",
            "This change adheres to automated code quality and security checks. Human review is still required before merging.",
            "",
        ])

    style_nits = analysis.get("style_nits", [])
    if style_nits:
        md.extend([
            "<details>",
            f"<summary>🎨 <b>Style & Minor Suggestions ({len(style_nits)})</b> — Non-blocking</summary>",
            "",
        ])
        for nit in style_nits:
            title = _escape_md_text(nit.get("title", "Style recommendation"))
            desc = _escape_md_text(nit.get("description", ""))
            fix = nit.get("suggested_fix")
            line = nit.get("line_start")
            loc_str = f" `Line {int(line)}`" if isinstance(line, int) else ""
            md.append(f"- **{title}**{loc_str}: {desc}")
            if fix:
                md.append(f"  - *Suggested adjustment:* `{_escape_md_text(str(fix).strip())}`")
        md.extend(["", "</details>", ""])

    growth_tips = analysis.get("growth_tips", [])
    if growth_tips:
        md.append("### 💡 Developer Growth & Best Practices")
        for tip in growth_tips:
            topic = _escape_md_text(tip.get("topic", "Best Practice"))
            advice = _escape_md_text(tip.get("advice", ""))
            safe_link = _safe_url(tip.get("learning_resource"))
            link_md = f" ([Reference Guide]({safe_link}))" if safe_link else ""
            md.append(f"- **{topic}**: {advice}{link_md}")
        md.append("")

    md.append("---")
    md.append("*Automated advisory report generated by Code Sarathi. Always perform human peer review.*")
    return "\n".join(md)


def post_github_pr_comment(comment_body: str) -> bool:
    github_token = os.environ.get("GITHUB_TOKEN")
    event_path = os.environ.get("GITHUB_EVENT_PATH")

    if not github_token or not event_path or not os.path.exists(event_path):
        return False

    try:
        with open(event_path, "r", encoding="utf-8") as f:
            event_data = json.load(f)

        comments_url = _safe_url(event_data.get("pull_request", {}).get("comments_url"))
        if not comments_url:
            return False

        headers = {
            "Authorization": f"Bearer {github_token}",
            "Accept": "application/vnd.github.v3+json",
        }
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(comments_url, json={"body": comment_body}, headers=headers)
            return resp.status_code == 201
    except Exception as e:
        sys.stderr.write(f"Warning: Failed to post GitHub PR comment: {e}\n")
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Automated Intelligent Code Reviewer Bot")
    parser.add_argument("--mode", choices=["pr", "pre-push", "pre-commit", "local"], default="local", help="Review trigger mode")
    parser.add_argument("--base-ref", default="origin/main", help="Base git reference to diff against in PR mode")
    parser.add_argument("--service-url", default=os.environ.get("REVIEWER_SERVICE_URL", ""), help="Deployed Code Sarathi service URL")
    parser.add_argument(
        "--fail-on-critical",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Exit non-zero if critical findings are found",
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
    if not diff_to_analyze:
        print("ℹ️ All modified files were excluded as generated/lockfile/asset files.")
        return 0

    local_pruning_summary = {
        "pruned_files_count": pruned_res.pruned_files_count,
        "reviewed_files_count": pruned_res.reviewed_files_count,
        "tokens_saved_estimate": pruned_res.estimated_tokens_saved,
        "reduction_percentage": pruned_res.reduction_percentage,
    } if pruned_res.pruned_files_count > 0 else None

    language = detect_language_from_diff(diff_to_analyze)
    repo_name = os.environ.get("GITHUB_REPOSITORY", "intelligent-code-reviewer")
    print(f"🔍 Analyzing diff ({len(diff_to_analyze.splitlines())} lines, detected {language})...")

    review_data = None
    if args.service_url:
        review_data = analyze_diff_remotely(args.service_url, diff_to_analyze, language, repo_name)
    if not review_data:
        review_data = analyze_diff_locally(diff_to_analyze, language)

    if local_pruning_summary and "pruning_summary" not in review_data:
        review_data["pruning_summary"] = local_pruning_summary

    markdown_comment = format_markdown_pr_comment(review_data)
    print("\n" + markdown_comment + "\n")

    if args.mode == "pr":
        posted = post_github_pr_comment(markdown_comment)
        if posted:
            print("✅ Successfully posted review comment to Pull Request.")

    analysis = review_data.get("analysis", {})
    findings = analysis.get("findings", [])
    has_critical = any(str(f.get("severity", "")).lower() == "critical" for f in findings)

    if has_critical and args.fail_on_critical:
        sys.stderr.write("❌ Review Quality Gate Failed: Critical security or defect issues detected.\n")
        return 1

    print("✅ Quality Gate Passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
