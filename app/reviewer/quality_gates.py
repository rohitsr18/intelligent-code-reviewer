"""Test coverage parser (Cobertura XML, LCOV, pytest-cov JSON) & PR merge quality gates.

Uses DTD/entity-rejecting XML parsing (no XXE) and deterministic policy thresholds to return
`pass`, `warn`, or `block` verdicts for CI/CD PR blocking.
"""

import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Set, Tuple

_MAX_REPORT_BYTES = 2_000_000
_XML_UNSAFE_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)


def _normalize_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").strip()


def _parse_cobertura(raw: str) -> Tuple[int, int, Dict[str, Tuple[int, int, Dict[int, int]]]]:
    if _XML_UNSAFE_RE.search(raw):
        raise ValueError("Refusing XML coverage report containing DOCTYPE or ENTITY declarations.")
    root = ET.fromstring(raw)
    total_lines = 0
    covered_lines = 0
    per_file: Dict[str, Tuple[int, int, Dict[int, int]]] = {}

    for cls in root.iter("class"):
        fname = _normalize_path(cls.attrib.get("filename") or "")
        if not fname:
            continue
        f_total, f_cov, line_hits = per_file.get(fname, (0, 0, {}))
        for line_el in cls.findall("./lines/line"):
            try:
                lineno = int(line_el.attrib.get("number") or "0")
                hits = int(line_el.attrib.get("hits") or "0")
            except ValueError:
                continue
            if lineno <= 0:
                continue
            if lineno not in line_hits:
                f_total += 1
                total_lines += 1
                if hits > 0:
                    f_cov += 1
                    covered_lines += 1
                line_hits[lineno] = hits
            elif hits > line_hits[lineno]:
                if line_hits[lineno] == 0 and hits > 0:
                    f_cov += 1
                    covered_lines += 1
                line_hits[lineno] = hits
        per_file[fname] = (f_total, f_cov, line_hits)
    return covered_lines, total_lines, per_file


def _parse_lcov(raw: str) -> Tuple[int, int, Dict[str, Tuple[int, int, Dict[int, int]]]]:
    cur_file = ""
    per_file: Dict[str, Tuple[int, int, Dict[int, int]]] = {}
    line_hits: Dict[int, int] = {}

    def _flush() -> None:
        if not cur_file:
            return
        f_total = len(line_hits)
        f_cov = sum(1 for h in line_hits.values() if h > 0)
        per_file[cur_file] = (f_total, f_cov, dict(line_hits))

    for ln in raw.splitlines():
        if ln.startswith("SF:"):
            _flush()
            cur_file = _normalize_path(ln[3:])
            line_hits = {}
        elif ln.startswith("DA:") and cur_file:
            parts = ln[3:].split(",", 2)
            if len(parts) >= 2:
                try:
                    lineno = int(parts[0])
                    hits = int(parts[1])
                except ValueError:
                    continue
                if lineno > 0:
                    line_hits[lineno] = max(line_hits.get(lineno, 0), hits)
        elif ln.strip() == "end_of_record":
            _flush()
            cur_file = ""
            line_hits = {}
    _flush()

    total_lines = sum(v[0] for v in per_file.values())
    covered_lines = sum(v[1] for v in per_file.values())
    return covered_lines, total_lines, per_file


def _parse_pytest_cov_json(raw: str) -> Tuple[int, int, Dict[str, Tuple[int, int, Dict[int, int]]]]:
    data = json.loads(raw)
    if not isinstance(data, dict) or "files" not in data:
        raise ValueError("Unsupported JSON coverage format; expected pytest-cov JSON with `files`.")
    per_file: Dict[str, Tuple[int, int, Dict[int, int]]] = {}
    for raw_path, meta in data["files"].items():
        if not isinstance(meta, dict):
            continue
        fname = _normalize_path(str(raw_path))
        executed = [int(x) for x in meta.get("executed_lines", []) if int(x) > 0]
        missing = [int(x) for x in meta.get("missing_lines", []) if int(x) > 0]
        hits: Dict[int, int] = dict.fromkeys(missing, 0)
        for ln in executed:
            hits[ln] = 1
        per_file[fname] = (len(hits), sum(1 for v in hits.values() if v > 0), hits)
    total_lines = sum(v[0] for v in per_file.values())
    covered_lines = sum(v[1] for v in per_file.values())
    return covered_lines, total_lines, per_file


def evaluate_coverage_report(
    *,
    report_content: str,
    report_format: str = "auto",
    changed_lines_by_file: Optional[Dict[str, List[int]]] = None,
    min_total_pct: float = 80.0,
    min_diff_pct: float = 80.0,
) -> Dict[str, Any]:
    """Parses Cobertura XML / LCOV / pytest-cov JSON and enforces total + diff coverage gates."""
    bounded = (report_content or "")[:_MAX_REPORT_BYTES].strip()
    if not bounded:
        raise ValueError("Coverage report content is empty.")

    fmt = (report_format or "auto").strip().lower()
    if fmt == "auto":
        if bounded.startswith("<"):
            fmt = "cobertura"
        elif bounded.startswith("{"):
            fmt = "pytest_json"
        else:
            fmt = "lcov"

    if fmt == "cobertura":
        cov_total, lines_total, per_file = _parse_cobertura(bounded)
    elif fmt == "lcov":
        cov_total, lines_total, per_file = _parse_lcov(bounded)
    elif fmt == "pytest_json":
        cov_total, lines_total, per_file = _parse_pytest_cov_json(bounded)
    else:
        raise ValueError("report_format must be 'auto', 'cobertura', 'lcov', or 'pytest_json'.")

    total_pct = round((cov_total / lines_total) * 100.0, 2) if lines_total > 0 else 100.0

    # Diff coverage on changed lines (exact path or suffix match)
    diff_total = 0
    diff_covered = 0
    uncovered_diff: Dict[str, List[int]] = {}
    if changed_lines_by_file:
        for raw_f, raw_lines in changed_lines_by_file.items():
            norm_f = _normalize_path(raw_f)
            entry = per_file.get(norm_f)
            if entry is None:
                entry = next(
                    (
                        v
                        for k, v in per_file.items()
                        if k.endswith("/" + norm_f) or norm_f.endswith("/" + k)
                    ),
                    None,
                )
            if entry is None:
                continue
            _, _, hit_map = entry
            wanted: Set[int] = {int(ln) for ln in raw_lines if int(ln) > 0}
            for ln in sorted(wanted):
                if ln not in hit_map:
                    continue
                diff_total += 1
                if hit_map[ln] > 0:
                    diff_covered += 1
                else:
                    uncovered_diff.setdefault(norm_f, []).append(ln)

    diff_pct: Optional[float] = (
        round((diff_covered / diff_total) * 100.0, 2) if diff_total > 0 else None
    )

    reasons: List[str] = []
    if total_pct < min_total_pct:
        reasons.append(f"Total coverage {total_pct}% is below threshold {min_total_pct}%.")
    if diff_pct is not None and diff_pct < min_diff_pct:
        reasons.append(
            f"Changed-line diff coverage {diff_pct}% is below threshold {min_diff_pct}%."
        )

    file_summaries = sorted(
        (
            {
                "file": fname,
                "covered_lines": fcov,
                "total_lines": ftot,
                "coverage_pct": round((fcov / ftot) * 100.0, 2) if ftot > 0 else 100.0,
            }
            for fname, (ftot, fcov, _) in per_file.items()
        ),
        key=lambda x: (x["coverage_pct"], x["file"]),
    )

    return {
        "format": fmt,
        "covered_lines": cov_total,
        "total_lines": lines_total,
        "total_coverage_pct": total_pct,
        "diff_covered_lines": diff_covered,
        "diff_total_lines": diff_total,
        "diff_coverage_pct": diff_pct,
        "min_total_pct": min_total_pct,
        "min_diff_pct": min_diff_pct,
        "decision": "block" if reasons else "pass",
        "blocking": bool(reasons),
        "reasons": reasons,
        "uncovered_diff_lines": uncovered_diff,
        "files": file_summaries[:200],
    }


def evaluate_quality_gate(
    *,
    review_score: Optional[int] = None,
    critical_findings: int = 0,
    high_findings: int = 0,
    secrets_found: int = 0,
    iac_blocking: bool = False,
    license_violations: int = 0,
    total_coverage_pct: Optional[float] = None,
    diff_coverage_pct: Optional[float] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluates unified PR quality & security merge gates returning pass/warn/block."""
    cfg = {
        "min_score": 70,
        "max_critical": 0,
        "max_high": 0,
        "block_on_secrets": True,
        "block_on_iac_high": True,
        "block_on_license_violations": True,
        "min_total_coverage_pct": 80.0,
        "min_diff_coverage_pct": 80.0,
    }
    if policy:
        cfg.update(policy)

    blocks: List[str] = []
    warnings: List[str] = []

    if review_score is not None and review_score < int(cfg["min_score"]):
        blocks.append(f"Review score {review_score} is below minimum {cfg['min_score']}.")
    if critical_findings > int(cfg["max_critical"]):
        blocks.append(
            f"{critical_findings} critical finding(s) exceed maximum {cfg['max_critical']}."
        )
    if high_findings > int(cfg["max_high"]):
        blocks.append(f"{high_findings} high finding(s) exceed maximum {cfg['max_high']}.")
    if cfg["block_on_secrets"] and secrets_found > 0:
        blocks.append(
            f"{secrets_found} exposed secret(s) detected — rotate and redact before merge."
        )
    if cfg["block_on_iac_high"] and iac_blocking:
        blocks.append("High/critical IaC or cloud misconfiguration detected.")
    if cfg["block_on_license_violations"] and license_violations > 0:
        blocks.append(f"{license_violations} dependency license policy violation(s) detected.")
    if total_coverage_pct is not None and total_coverage_pct < float(cfg["min_total_coverage_pct"]):
        blocks.append(
            f"Total coverage {total_coverage_pct}% is below gate {cfg['min_total_coverage_pct']}%."
        )
    if diff_coverage_pct is not None and diff_coverage_pct < float(cfg["min_diff_coverage_pct"]):
        blocks.append(
            f"Diff coverage {diff_coverage_pct}% is below gate {cfg['min_diff_coverage_pct']}%."
        )
    if not blocks and high_findings > 0:
        warnings.append(f"{high_findings} high finding(s) present (within allowed warning policy).")

    decision = "block" if blocks else ("warn" if warnings else "pass")
    return {
        "decision": decision,
        "merge_allowed": not blocks,
        "policy": cfg,
        "blocking_reasons": blocks,
        "warnings": warnings,
        "github_check_conclusion": (
            "failure" if decision == "block" else ("neutral" if decision == "warn" else "success")
        ),
    }
