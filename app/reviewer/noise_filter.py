"""Intelligent Review Noise Reducer & Anti-Nitpick Filter.

Filters, deduplicates, and consolidates review findings to maximize Signal-to-Noise Ratio (SNR)
while never dropping distinct findings on long file paths or demoting substantive defects.
"""

from typing import Dict, List, Optional, Tuple

from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)


class NoiseFilter:
    """Filters, deduplicates, and consolidates review findings."""

    SEVERITY_LEVELS: Dict[str, int] = {
        "info": 1,
        "low": 2,
        "medium": 3,
        "high": 4,
        "critical": 5,
    }

    STYLE_NIT_KEYWORDS = (
        "naming convention",
        "variable name",
        "casing convention",
        "inconsistent casing",
        "whitespace",
        "blank line",
        "docstring",
        "comment phrasing",
        "style convention",
        "redundant parenthesis",
        "cosmetic",
    )

    def __init__(self, default_min_severity: str = "low") -> None:
        self.default_min_severity = default_min_severity.lower()

    def is_style_nit(self, finding: ReviewFinding) -> bool:
        """Identifies minor stylistic nitpicks without demoting substantive bugs/security/architecture."""
        if finding.category in (
            FindingCategory.SECURITY,
            FindingCategory.BUG,
            FindingCategory.ARCHITECTURE,
            FindingCategory.PERFORMANCE,
        ):
            return False

        if finding.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH):
            return False

        if finding.category == FindingCategory.STYLE:
            return True

        title_lower = finding.title.lower()
        return any(kw in title_lower for kw in self.STYLE_NIT_KEYWORDS)

    def deduplicate_findings(self, findings: List[ReviewFinding]) -> List[ReviewFinding]:
        """Deduplicates genuinely redundant findings preserving line range and rule IDs."""
        seen: Dict[
            Tuple[Optional[int], Optional[int], FindingCategory, str, str], ReviewFinding
        ] = {}

        for f in findings:
            norm_title = (
                "".join(ch for ch in f.title.lower() if ch.isalnum() or ch in ("/", ".", "_"))
                or f.title.strip().lower()
            )
            key = (f.line_start, f.line_end, f.category, norm_title, f.rule_id or "")

            if key not in seen:
                seen[key] = f
            else:
                existing = seen[key]
                if self.SEVERITY_LEVELS.get(f.severity.value, 0) > self.SEVERITY_LEVELS.get(
                    existing.severity.value, 0
                ):
                    seen[key] = f

        return list(seen.values())

    MANDATORY_EXEMPT_RULE_IDS = {
        "PROMPT-GUARD-001",
        "PROMPT-GUARD-WARN-001",
        "SUPPLY-CHAIN-001",
        "SEC-SUPPLY-CHAIN-001",
        "SYS-BATCH-ERR-001",
        "SYS-BATCH-LIMIT-001",
    }

    def _is_severity_exempt(self, finding: ReviewFinding) -> bool:
        if finding.rule_id and finding.rule_id in self.MANDATORY_EXEMPT_RULE_IDS:
            return True
        if finding.category == FindingCategory.SECURITY and finding.severity in (
            FindingSeverity.CRITICAL,
            FindingSeverity.HIGH,
        ):
            return True
        return False

    def filter_and_consolidate(
        self,
        analysis: ReviewAnalysisResult,
        min_severity: Optional[str] = None,
        consolidate_nits: bool = True,
    ) -> ReviewAnalysisResult:
        """Applies severity thresholds, preserves mandatory security/system alerts, and deduplicates."""
        floor_name = (min_severity or self.default_min_severity).strip().lower()
        floor_level = self.SEVERITY_LEVELS.get(floor_name, self.SEVERITY_LEVELS.get("low", 2))

        incoming_findings = list(analysis.findings or [])
        incoming_nits = list(analysis.style_nits or [])
        original_total = len(incoming_findings) + len(incoming_nits)

        # NEVER allow substantive defects or Critical/High findings to hide in style_nits
        promoted_from_nits: List[ReviewFinding] = []
        retained_nits: List[ReviewFinding] = []
        for nit in incoming_nits:
            if not self.is_style_nit(nit):
                promoted_from_nits.append(nit)
            else:
                retained_nits.append(nit)

        raw_findings = self.deduplicate_findings(incoming_findings + promoted_from_nits)
        primary_findings: List[ReviewFinding] = []
        style_nits: List[ReviewFinding] = []

        for f in raw_findings:
            f_level = self.SEVERITY_LEVELS.get(f.severity.value, 1)
            if f_level < floor_level and not self._is_severity_exempt(f):
                continue
            if consolidate_nits and self.is_style_nit(f):
                style_nits.append(f)
            else:
                primary_findings.append(f)

        # Apply floor filter to pre-existing genuine style nits too
        for nit in retained_nits:
            if self.SEVERITY_LEVELS.get(nit.severity.value, 1) >= floor_level:
                style_nits.append(nit)

        primary_findings.sort(
            key=lambda x: self.SEVERITY_LEVELS.get(x.severity.value, 0),
            reverse=True,
        )

        analysis.style_nits = self.deduplicate_findings(style_nits)
        analysis.findings = primary_findings
        analysis.noise_reduction_applied = (
            len(analysis.style_nits) > 0
            or (len(analysis.findings) + len(analysis.style_nits)) < original_total
        )
        return analysis
