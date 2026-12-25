"""Blast-Radius & Cross-File Risk Scorer.

Answers 'Should this merge?' by combining file sensitivity tier, git churn hotspots,
and cross-file import/caller fan-in to route high-risk PRs to senior reviewers while
fast-tracking low-risk docs/UI changes.
"""

import re
from typing import Dict, List, Optional, Set

from pydantic import BaseModel, Field

from app.reviewer.diff_utils import split_unified_diff
from app.security.sanitizer import redact_snippet

_HIGH_RISK_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:auth|iap|security|sanitizer|prompt_guard|payment|payments|billing|checkout|crypto|secrets|gateway|middleware|migrations?|alembic|terraform|iac|rbac|\.github/workflows)(?:/|\.|$)"
)
_LOW_RISK_PATH_RE = re.compile(
    r"(?i)(?:\.md$|\.rst$|\.txt$|^docs/|^README|^CHANGELOG|\.css$|\.svg$|\.png$|\.jpg$)"
)
_IMPORT_REF_RE = re.compile(
    r"(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+)|require\(\s*['\"]([^'\"]+)['\"]\s*\))"
)


class BlastRadiusReport(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    risk_level: str  # LOW | MEDIUM | HIGH
    routing_recommendation: str  # fast_track | standard_review | senior_security_review
    recommended_reviewers: List[str] = Field(default_factory=list)
    changed_files: List[str] = Field(default_factory=list)
    hotspot_files: List[str] = Field(default_factory=list)
    high_risk_files: List[str] = Field(default_factory=list)
    high_fan_in_symbols: List[str] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)


class BlastRadiusScorer:
    """Computes merge risk scores and reviewer routing recommendations."""

    def score(
        self,
        code_or_diff: str,
        *,
        filename: Optional[str] = None,
        churn_counts: Optional[Dict[str, int]] = None,
        repo_imports: Optional[Dict[str, List[str]]] = None,
    ) -> BlastRadiusReport:
        files_map: Dict[str, str] = {}
        try:
            units = split_unified_diff(code_or_diff or "")
            for unit in units:
                path = unit.b_path or unit.a_path
                if path and path != "/dev/null":
                    files_map[path] = "\n".join(unit.lines)
        except Exception:
            pass

        if not files_map and filename:
            files_map[filename] = code_or_diff or ""

        changed_files = sorted(files_map.keys())
        churn = {k: int(v) for k, v in (churn_counts or {}).items() if isinstance(v, int)}

        score = 10
        reasons: List[str] = []
        high_risk_files: List[str] = []
        hotspot_files: List[str] = []
        reviewers: Set[str] = set()

        all_low_risk = bool(changed_files) and all(
            _LOW_RISK_PATH_RE.search(p) for p in changed_files
        )
        if all_low_risk:
            score = 8
            reasons.append("Change touches documentation/static UI assets only.")
        else:
            for path in changed_files:
                if _HIGH_RISK_PATH_RE.search(path):
                    high_risk_files.append(path)
                    score += 35
                    if any(tok in path.lower() for tok in ("pay", "billing", "checkout")):
                        reviewers.add("payments-owner")
                    elif any(tok in path.lower() for tok in ("auth", "iap", "security", "rbac")):
                        reviewers.add("senior-security")
                    elif any(tok in path.lower() for tok in ("terraform", "workflow", "gateway")):
                        reviewers.add("platform-sre")
                    else:
                        reviewers.add("senior-engineer")

            if high_risk_files:
                reasons.append(
                    f"Touches {len(high_risk_files)} high-sensitivity file(s): {', '.join(high_risk_files[:5])}."
                )

            if len(changed_files) >= 6:
                score += 15
                reasons.append(f"Large cross-file change ({len(changed_files)} files modified).")
            elif len(changed_files) >= 3:
                score += 8

        # Git churn hotspots (50+ commits = hotspot, 20-49 = elevated churn)
        for path in changed_files:
            commits = churn.get(path, 0)
            if commits >= 50:
                hotspot_files.append(path)
                score += 25
                reasons.append(f"Git churn hotspot: {path} ({commits} commits).")
                reviewers.add("domain-owner")
            elif commits >= 20:
                score += 12
                reasons.append(f"Elevated churn: {path} ({commits} commits).")

        # Cross-file import / caller fan-in graph
        fan_in: Dict[str, Set[str]] = {}
        for src_file, text in files_map.items():
            for match in _IMPORT_REF_RE.finditer(text or ""):
                target = next((g for g in match.groups() if g), "")
                if target:
                    fan_in.setdefault(target, set()).add(src_file)
        for src_file, imports in (repo_imports or {}).items():
            for target in imports:
                fan_in.setdefault(target, set()).add(src_file)

        high_fan_in = sorted(sym for sym, callers in fan_in.items() if len(callers) >= 2)[:15]
        if high_fan_in:
            score += min(20, len(high_fan_in) * 5)
            reasons.append(
                f"Shared cross-file dependency fan-in detected ({', '.join(high_fan_in[:5])})."
            )

        final_score = max(0, min(100, score))
        if final_score >= 65 or high_risk_files and hotspot_files:
            level = "HIGH"
            routing = "senior_security_review"
            reviewers.add("senior-engineer")
        elif final_score >= 30:
            level = "MEDIUM"
            routing = "standard_review"
            if not reviewers:
                reviewers.add("team-peer")
        else:
            level = "LOW"
            routing = "fast_track"
            reviewers = {"auto-eligible-peer"}

        safe_reasons = [redact_snippet(r) or r for r in reasons]
        safe_files = [redact_snippet(f) or f for f in changed_files]
        safe_hotspots = [redact_snippet(f) or f for f in hotspot_files]
        safe_high = [redact_snippet(f) or f for f in high_risk_files]

        return BlastRadiusReport(
            risk_score=final_score,
            risk_level=level,
            routing_recommendation=routing,
            recommended_reviewers=sorted(reviewers),
            changed_files=safe_files[:50],
            hotspot_files=safe_hotspots[:20],
            high_risk_files=safe_high[:20],
            high_fan_in_symbols=[redact_snippet(s) or s for s in high_fan_in],
            reasons=safe_reasons[:20],
        )
