"""Full-repository multi-file static, IaC, complexity, slop & secret analysis (beyond PR diffs)."""

from typing import Any, Dict, List

from app.reviewer.complexity_and_smells import analyze_complexity_and_smells
from app.reviewer.iac_scanner import scan_iac_content
from app.reviewer.quality_gates import evaluate_quality_gate
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.slop_detector import AISlopDetector
from app.security.sanitizer import get_cached_sanitizer

_MAX_FILES = 100


def _infer_lang(path: str) -> str:
    low = path.lower()
    if low.endswith(".py"):
        return "python"
    if low.endswith((".ts", ".tsx")):
        return "typescript"
    if low.endswith((".js", ".jsx", ".mjs")):
        return "javascript"
    if low.endswith(".go"):
        return "go"
    if low.endswith(".java"):
        return "java"
    return "generic"


def analyze_repository(files: List[Dict[str, str]]) -> Dict[str, Any]:
    """Runs SAST, DLP secrets, IaC/cloud, complexity/smells, and slop analysis across a repo snapshot."""
    sanitizer = get_cached_sanitizer()
    sast = SASTScanner()
    slop_detector = AISlopDetector()

    hotspots: List[Dict[str, Any]] = []
    totals = {
        "sast_findings": 0,
        "secrets_redacted": 0,
        "iac_findings": 0,
        "iac_blocking": False,
        "code_smells": 0,
        "complex_functions": 0,
        "slop_findings": 0,
        "critical": 0,
        "high": 0,
    }
    scanned = 0

    for item in files[:_MAX_FILES]:
        raw_path = str(item.get("path") or "").replace("\\", "/").strip()
        if not raw_path or raw_path.startswith("/") or ".." in raw_path.split("/"):
            continue
        if "\x00" in raw_path:
            continue
        content = str(item.get("content") or "")[:200_000]
        scanned += 1
        lang = _infer_lang(raw_path)

        san_res = sanitizer.sanitize(content)
        sast_res = (
            sast.scan(content, language=lang, filename=raw_path) if lang != "generic" else None
        )
        iac_res = scan_iac_content(content, filename=raw_path)
        cx_res = (
            analyze_complexity_and_smells(content, language=lang)
            if lang != "generic"
            else {"smells_count": 0, "complex_functions_count": 0}
        )
        slop_report = (
            slop_detector.detect(content, language=lang)
            if lang in ("python", "javascript", "typescript")
            else None
        )

        s_crit = sast_res.critical_count if sast_res else 0
        s_high = sast_res.high_count if sast_res else 0
        s_total = sast_res.total_findings if sast_res else 0
        i_crit = iac_res["counts_by_severity"].get("critical", 0)
        i_high = iac_res["counts_by_severity"].get("high", 0)
        redactions_cnt = len(san_res.redactions)
        slop_cnt = slop_report.total_findings if slop_report else 0

        totals["sast_findings"] += s_total
        totals["secrets_redacted"] += redactions_cnt
        totals["iac_findings"] += iac_res["total_findings"]
        totals["iac_blocking"] = bool(totals["iac_blocking"] or i_crit > 0 or i_high > 0)
        totals["code_smells"] += cx_res["smells_count"]
        totals["complex_functions"] += cx_res["complex_functions_count"]
        totals["slop_findings"] += slop_cnt
        totals["critical"] += s_crit + i_crit
        totals["high"] += s_high + i_high

        risk_points = (
            (s_crit + i_crit) * 15
            + (s_high + i_high) * 8
            + redactions_cnt * 10
            + cx_res["complex_functions_count"] * 3
            + cx_res["smells_count"]
            + slop_cnt * 2
        )
        if risk_points > 0:
            hotspots.append(
                {
                    "path": raw_path,
                    "risk_points": risk_points,
                    "sast": s_total,
                    "iac": iac_res["total_findings"],
                    "secrets": redactions_cnt,
                    "complex_functions": cx_res["complex_functions_count"],
                    "smells": cx_res["smells_count"],
                }
            )

    hotspots.sort(key=lambda h: -h["risk_points"])
    penalty = (
        totals["critical"] * 20
        + totals["high"] * 8
        + totals["secrets_redacted"] * 12
        + min(30, totals["code_smells"])
        + min(20, totals["complex_functions"] * 2)
    )
    repo_score = max(0, 100 - penalty)
    gate = evaluate_quality_gate(
        review_score=repo_score,
        critical_findings=totals["critical"],
        high_findings=totals["high"],
        secrets_found=totals["secrets_redacted"],
        iac_blocking=bool(totals["iac_blocking"]),
    )
    return {
        "files_scanned": scanned,
        "repo_health_score": repo_score,
        "totals": totals,
        "hotspots": hotspots[:25],
        "quality_gate": gate,
    }
