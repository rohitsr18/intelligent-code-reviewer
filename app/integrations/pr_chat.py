"""Evidence-grounded, DLP-sanitized, PromptGuard-protected PR Chat / Q&A on diffs."""

import re
from typing import Any, Dict, List, Optional

from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import get_cached_sanitizer

_guard = PromptGuard()


def answer_pr_question(
    *,
    question: str,
    diff_text: str,
    findings: Optional[List[Dict[str, Any]]] = None,
    summary: str = "",
    file_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Answers developer Q&A strictly grounded in redacted diff hunks and recorded findings.

    Never executes submitted code and runs deterministic local retrieval when no LLM call is made.
    """
    san = get_cached_sanitizer()
    q_clean = san.sanitize_metadata(question or "") or ""
    q_check = _guard.inspect_and_wrap(q_clean, language="text")
    if q_check.risk_score >= 0.9:
        return {
            "blocked": True,
            "reason": "Question blocked by PromptGuard due to high-risk prompt-injection patterns.",
            "answer": "I cannot answer requests that attempt to override review safety instructions.",
            "citations": [],
            "redactions": 0,
        }

    san_diff_res = san.sanitize(diff_text or "")
    sanitized_diff = san_diff_res.sanitized_code
    lines = sanitized_diff.splitlines()

    keywords = {
        tok
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", q_clean.lower())
        if tok not in {"what", "why", "how", "does", "this", "that", "with", "from", "have", "the"}
    }

    citations: List[Dict[str, Any]] = []
    scored_lines: List[tuple] = []
    for lineno, ln in enumerate(lines, start=1):
        low = ln.lower()
        hits = sum(1 for kw in keywords if kw in low)
        if hits > 0:
            scored_lines.append((hits, lineno, ln.strip()[:180]))
    scored_lines.sort(key=lambda t: (-t[0], t[1]))
    for _hits, lineno, snippet in scored_lines[:6]:
        citations.append({"file": file_path or "diff", "line": lineno, "snippet": snippet})

    matching_findings: List[Dict[str, Any]] = []
    for f in (findings or [])[:100]:
        blob = f"{f.get('title', '')} {f.get('message', '')} {f.get('rule_id', '')}".lower()
        if not keywords or any(kw in blob for kw in keywords):
            matching_findings.append(
                {
                    "rule_id": f.get("rule_id"),
                    "severity": f.get("severity"),
                    "line": f.get("line"),
                    "title": f.get("title") or f.get("message", "")[:80],
                }
            )
    matching_findings = matching_findings[:6]

    parts: List[str] = []
    if summary:
        parts.append(f"Context: {(san.sanitize_metadata(summary) or '')[:320]}")
    if matching_findings:
        parts.append(
            f"Relevant finding(s) ({len(matching_findings)}): "
            + "; ".join(
                f"[{mf['severity']}] L{mf['line']} {mf['title']}" for mf in matching_findings
            )
        )
    if citations:
        parts.append(
            "Matched diff evidence: "
            + "; ".join(f"{c['file']}:{c['line']} (`{c['snippet'][:70]}`)" for c in citations[:4])
        )
    if not parts:
        parts.append(
            "No exact lines or recorded findings matched your question in the provided diff. "
            "Ask using a symbol, rule ID, line number, or keyword from the patch."
        )

    return {
        "blocked": False,
        "answer": "\n".join(parts),
        "citations": citations,
        "related_findings": matching_findings,
        "redactions": len(san_diff_res.redactions),
        "mode": "grounded_deterministic",
    }
