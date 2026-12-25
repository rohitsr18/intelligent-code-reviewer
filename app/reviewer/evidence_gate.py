"""Strict Evidence Gate, Quiet Mode Nitpick Bundler, and Auto-Resolve Tracker.

Prevents speculative AI comments, collapses minor nitpicks into one quiet digest, and tracks
which findings from earlier commits/revisions are automatically resolved by follow-up fixes.
"""

import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from app.reviewer.diff_utils import split_lines_lf
from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding
from app.reviewer.noise_filter import NoiseFilter

_BACKTICK_SYMBOL_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_./:-]{1,64})`")
_DIFF_FILE_RE = re.compile(r"^(?:diff --git a/(\S+) b/(\S+)|\+\+\+ b/(\S+))$", re.MULTILINE)


def _extract_known_files(code: str, extra_files: Optional[Iterable[str]] = None) -> Set[str]:
    files: Set[str] = set()
    for m in _DIFF_FILE_RE.finditer(code or ""):
        for g in m.groups():
            if g and g != "/dev/null":
                files.add(g.strip())
                files.add(g.rsplit("/", 1)[-1].strip())
    for item in extra_files or []:
        if item:
            files.add(str(item).strip())
            files.add(str(item).rsplit("/", 1)[-1].strip())
    return files


def _is_mandatory_exempt(finding: ReviewFinding) -> bool:
    if finding.rule_id and finding.rule_id in NoiseFilter.MANDATORY_EXEMPT_RULE_IDS:
        return True
    if finding.category == FindingCategory.SECURITY and finding.severity in (
        FindingSeverity.CRITICAL,
        FindingSeverity.HIGH,
    ):
        return True
    return False


class EvidenceGate:
    """Rejects speculative AI comments lacking an exact line, file, rule, or code-symbol citation."""

    def apply(
        self,
        findings: List[ReviewFinding],
        *,
        code: str,
        filename: Optional[str] = None,
        known_files: Optional[Iterable[str]] = None,
    ) -> Tuple[List[ReviewFinding], Dict[str, Any]]:
        lines = split_lines_lf(code or "")
        total_lines = max(1, len(lines))
        extra = list(known_files or [])
        if filename:
            extra.append(filename)
        file_anchors = _extract_known_files(code or "", extra_files=extra)
        code_text = code or ""

        kept: List[ReviewFinding] = []
        suppressed: List[str] = []

        for f in findings:
            if _is_mandatory_exempt(f) or bool(f.rule_id):
                kept.append(f)
                continue

            has_valid_line = (
                isinstance(f.line_start, int)
                and not isinstance(f.line_start, bool)
                and 1 <= f.line_start <= total_lines
            )
            combined_text = f"{f.title or ''} {f.description or ''}"
            has_file_ref = any(
                fname and len(fname) >= 3 and fname in combined_text for fname in file_anchors
            )
            has_symbol_ref = any(
                sym in code_text for sym in _BACKTICK_SYMBOL_RE.findall(combined_text)
            )

            if has_valid_line or has_file_ref or has_symbol_ref:
                kept.append(f)
            else:
                suppressed.append((f.title or "Speculative finding")[:120])

        summary: Dict[str, Any] = {
            "enabled": True,
            "verified_count": len(kept),
            "suppressed_speculative_count": len(suppressed),
            "suppressed_titles": suppressed[:20],
        }
        return kept, summary


def build_quiet_digest(style_nits: List[ReviewFinding]) -> Optional[Dict[str, Any]]:
    """Bundles minor nitpicks into a single collapsed digest for Quiet Mode."""
    if not style_nits:
        return None
    return {
        "collapsed": True,
        "count": len(style_nits),
        "summary": f"{len(style_nits)} minor style/nitpick note(s) bundled into one collapsed comment.",
        "items": [
            {
                "title": n.title,
                "line_start": n.line_start,
                "severity": n.severity.value,
                "description": n.description,
                "suggested_fix": n.suggested_fix,
            }
            for n in style_nits[:30]
        ],
    }


def _finding_fingerprint(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    rule_id = str(finding.get("rule_id") or "").strip().upper()
    cat = str(finding.get("category") or "").strip().lower()
    raw_title = str(finding.get("title") or "").strip().lower()
    norm_title = "".join(ch for ch in raw_title if ch.isalnum() or ch in ("/", ".", "_"))
    anchor = rule_id if rule_id else norm_title[:100]
    if not anchor:
        anchor = str(finding.get("description") or "").strip().lower()[:80]
    return (anchor, cat, str(finding.get("severity") or "").strip().lower() if not rule_id else "")


def compute_resolved_findings(
    previous_findings: List[Dict[str, Any]],
    current_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Identifies findings from prior commits/revisions that are now fixed (auto-resolved)."""
    current_keys = {_finding_fingerprint(f) for f in (current_findings or [])}
    prev_keys: Set[Tuple[str, str, str]] = set()
    resolved: List[Dict[str, Any]] = []
    persisting = 0

    for prev in previous_findings or []:
        fp = _finding_fingerprint(prev)
        prev_keys.add(fp)
        if fp not in current_keys:
            resolved.append(
                {
                    "rule_id": prev.get("rule_id"),
                    "category": prev.get("category"),
                    "severity": prev.get("severity"),
                    "title": prev.get("title"),
                    "line_start": prev.get("line_start"),
                    "status": "auto_resolved",
                }
            )
        else:
            persisting += 1

    new_count = len(
        [f for f in (current_findings or []) if _finding_fingerprint(f) not in prev_keys]
    )
    return {
        "resolved_count": len(resolved),
        "persisting_count": persisting,
        "new_findings_count": new_count,
        "resolved_findings": resolved,
        "auto_resolve_summary": (
            f"Auto-resolved {len(resolved)} finding(s); {persisting} persisting, {new_count} new."
        ),
    }
