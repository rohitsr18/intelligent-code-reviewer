"""Nightly live F1 and Recall evaluator for the full CodeClap deterministic pipeline
plus real-world human-labeled customer PR outcomes.

Executes CodeClap's real production engines against the versioned ground-truth corpus in
`app.evals.benchmark_corpus`, aggregates human-labeled customer PR outcomes separately,
persists the snapshot atomically (`QUALITY_SCORES_PATH` + 90-day `QUALITY_HISTORY_PATH`),
and schedules automatic recalculation every night after 12:00 AM (`00:05` in
`QUALITY_EVAL_TIMEZONE`). Zero hardcoded or fabricated scores.
"""

import asyncio
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[misc,assignment]

from app.core.config import get_settings
from app.evals.benchmark_corpus import (
    ARCHITECTURE_CASES,
    CORPUS_VERSION,
    LOGGING_CASES,
    SECURITY_CASES,
    TESTING_CASES,
    EvalCase,
)
from app.evals.pr_outcomes import PrOutcomeStore, get_pr_outcome_store
from app.reviewer.arch_linter import RepoArchitecturalLinter
from app.reviewer.complexity_and_smells import analyze_complexity_and_smells
from app.reviewer.dependency_auditor import DependencyAuditor
from app.reviewer.iac_scanner import scan_iac_content
from app.reviewer.intent_sweeper import IntentArtifactSweeper
from app.reviewer.mcp_scanner import MCPAgentSecurityScanner
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.schema_drift_detector import SchemaContractDriftDetector
from app.reviewer.slop_detector import AISlopDetector
from app.reviewer.test_auditor import TestHealthAuditor
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer

logger = logging.getLogger(__name__)

_MAX_SNAPSHOT_BYTES = 262_144
_MAX_HISTORY_DAYS = 90
_NIGHTLY_HOUR = 0
_NIGHTLY_MINUTE = 5
_IST_OFFSET = timezone(timedelta(hours=5, minutes=30), name="IST")

_mem_lock = threading.Lock()
_cached_snapshot: Optional[Dict[str, Any]] = None


def _resolve_tz(tz_name: str):
    cleaned = (tz_name or "Asia/Kolkata").strip()
    if cleaned.upper() == "UTC":
        return timezone.utc
    if cleaned in ("Asia/Kolkata", "Asia/Calcutta", "IST"):
        if ZoneInfo is not None:
            try:
                return ZoneInfo("Asia/Kolkata")
            except Exception:
                return _IST_OFFSET
        return _IST_OFFSET
    if ZoneInfo is not None:
        try:
            return ZoneInfo(cleaned)
        except Exception:
            logger.warning("Unknown QUALITY_EVAL_TIMEZONE '%s'; falling back to UTC.", cleaned)
    return timezone.utc


def compute_next_nightly_run(
    now_utc: Optional[datetime] = None, tz_name: str = "Asia/Kolkata"
) -> datetime:
    """Returns the next 00:05 (after 12:00 AM) timestamp in `tz_name` as a UTC datetime."""
    ref = now_utc or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    tz = _resolve_tz(tz_name)
    local_now = ref.astimezone(tz)
    target_local = local_now.replace(
        hour=_NIGHTLY_HOUR, minute=_NIGHTLY_MINUTE, second=0, microsecond=0
    )
    if target_local <= local_now:
        target_local = target_local + timedelta(days=1)
    return target_local.astimezone(timezone.utc)


def _format_local_ts(dt_utc: datetime, tz_name: str) -> str:
    tz = _resolve_tz(tz_name)
    local_dt = dt_utc.astimezone(tz)
    tz_label = local_dt.tzname() or tz_name
    return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} {tz_label}"


def _detect_security(
    case: EvalCase,
    sast: SASTScanner,
    mcp: MCPAgentSecurityScanner,
    deps: DependencyAuditor,
    sanitizer: CodeSanitizer,
    guard: PromptGuard,
) -> bool:
    if sast.scan(case.code, language=case.language, filename=case.filename).findings:
        return True
    if mcp.scan(case.code, filename=case.filename).findings:
        return True
    if case.language in ("dockerfile", "hcl", "yaml", "terraform") or case.filename.endswith(
        (".tf", "Dockerfile", ".yaml", ".yml")
    ):
        if scan_iac_content(case.code, filename=case.filename).get("findings"):
            return True
    if deps.audit_dependencies(case.code, filename=case.filename).findings:
        return True
    if sanitizer.sanitize(case.code).redactions:
        return True
    if not guard.inspect_and_wrap(case.code, language=case.language).is_safe:
        return True
    return False


def _detect_logging(case: EvalCase, sweeper: IntentArtifactSweeper) -> bool:
    art = sweeper.sweep_artifacts(case.code, language=case.language, filename=case.filename)
    smell_res = analyze_complexity_and_smells(case.code, language=case.language)
    smells = smell_res.get("smells") or []
    log_smell_hit = any(
        any(
            kw in str(item.get("message") or "").lower()
            for kw in ("logging", "console.log", "except exception", "print")
        )
        for item in smells
        if isinstance(item, dict)
    )
    log_art_hit = any(
        any(
            kw in f"{a.title} {a.description} {a.rule_id}".lower()
            for kw in ("print", "console", "log", "stacktrace")
        )
        for a in art
    )
    return log_art_hit or log_smell_hit


def _detect_testing(case: EvalCase, auditor: TestHealthAuditor, slop: AISlopDetector) -> bool:
    if auditor.audit_code(case.code, language=case.language, filename=case.filename).findings:
        return True
    slop_res = slop.detect(case.code, filename=case.filename, language=case.language)
    return any(f.kind == "missing_branch_tests" for f in slop_res.findings)


def _detect_architecture(
    case: EvalCase,
    arch: RepoArchitecturalLinter,
    drift: SchemaContractDriftDetector,
    slop: AISlopDetector,
) -> bool:
    if arch.lint(case.code, filename=case.filename, language=case.language).findings:
        return True
    if drift.detect_drift(case.code, filename=case.filename, language=case.language).findings:
        return True
    slop_res = slop.detect(case.code, filename=case.filename, language=case.language)
    return any(f.kind != "missing_branch_tests" for f in slop_res.findings)


def _score_category(
    category: str,
    label: str,
    engines: List[str],
    cases: Tuple[EvalCase, ...],
    detector,
) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for case in cases:
        predicted = bool(detector(case))
        if predicted and case.expected_issue:
            tp += 1
        elif predicted and not case.expected_issue:
            fp += 1
        elif not predicted and case.expected_issue:
            fn += 1
        else:
            tn += 1

    precision: Optional[float] = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall: Optional[float] = (tp / (tp + fn)) if (tp + fn) > 0 else None
    f1: Optional[float] = (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else None

    return {
        "category": category,
        "label": label,
        "engines": engines,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "samples_evaluated": len(cases),
        "positive_samples": tp + fn,
        "negative_samples": tn + fp,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "precision_pct": round(precision * 100.0, 2) if precision is not None else None,
        "recall_pct": round(recall * 100.0, 2) if recall is not None else None,
        "f1_pct": round(f1 * 100.0, 2) if f1 is not None else None,
    }


def _resolve_scores_path(
    *, persist_path: Optional[Path] = None, allow_in_test: bool = False
) -> Optional[Path]:
    if persist_path is not None:
        return persist_path
    settings = get_settings()
    if settings.environment.strip().lower() == "test" and not allow_in_test:
        return None
    raw = (settings.quality_scores_path or "").strip()
    return Path(raw) if raw else None


def _save_snapshot_atomic(snapshot: Dict[str, Any], path: Path) -> None:
    if path.is_symlink():
        logger.warning("Refusing to write quality scores snapshot through symlink.")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    body = json.dumps(snapshot, indent=2, sort_keys=True).encode("utf-8")
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.write(fd, body)
    finally:
        os.close(fd)
    os.replace(str(tmp_path), str(path))


def _load_snapshot(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.exists() or path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _MAX_SNAPSHOT_BYTES:
            logger.warning("Ignoring oversized quality scores snapshot file.")
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("categories"), list):
            return None
        if not data.get("calculated_at"):
            return None
        return data
    except Exception as exc:
        logger.warning("Failed to load quality scores snapshot (%s)", type(exc).__name__)
        return None


def _resolve_history_path(
    *, scores_path: Optional[Path] = None, history_path: Optional[Path] = None
) -> Optional[Path]:
    if history_path is not None:
        return history_path
    if scores_path is not None:
        return scores_path.parent / f"{scores_path.stem}_history.json"
    settings = get_settings()
    if settings.environment.strip().lower() == "test":
        return None
    raw = (settings.quality_history_path or "").strip()
    return Path(raw) if raw else None


def _load_history(path: Optional[Path]) -> List[Dict[str, Any]]:
    if path is None or not path.exists() or path.is_symlink() or not path.is_file():
        return []
    try:
        if path.stat().st_size > _MAX_SNAPSHOT_BYTES:
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []
    except Exception as exc:
        logger.warning("Failed to load quality history (%s)", type(exc).__name__)
        return []


def _append_history_entry(
    history: List[Dict[str, Any]], snapshot: Dict[str, Any], tz_name: str
) -> List[Dict[str, Any]]:
    calc_dt = datetime.fromisoformat(str(snapshot["calculated_at"]).replace("Z", "+00:00"))
    date_key = calc_dt.astimezone(_resolve_tz(tz_name)).date().isoformat()
    rw = snapshot.get("real_world") or {}
    rw_cats = {c["category"]: c for c in (rw.get("categories") or []) if isinstance(c, dict)}
    bm_cats = {c["category"]: c for c in (snapshot.get("categories") or []) if isinstance(c, dict)}
    entry: Dict[str, Any] = {
        "date": date_key,
        "calculated_at": snapshot["calculated_at"],
        "real_world_total_labeled": int(rw.get("total_labeled") or 0),
        "real_world": {
            cat: {
                "f1_pct": rw_cats.get(cat, {}).get("f1_pct"),
                "recall_pct": rw_cats.get(cat, {}).get("recall_pct"),
                "precision_pct": rw_cats.get(cat, {}).get("precision_pct"),
                "total_labeled": rw_cats.get(cat, {}).get("total_labeled", 0),
            }
            for cat in ("security", "logging", "testing")
        },
        "benchmark": {
            cat: {
                "f1_pct": bm_cats.get(cat, {}).get("f1_pct"),
                "recall_pct": bm_cats.get(cat, {}).get("recall_pct"),
            }
            for cat in ("security", "logging", "testing", "architecture")
        },
    }
    filtered = [h for h in history if h.get("date") != date_key]
    filtered.append(entry)
    filtered.sort(key=lambda h: str(h.get("date") or ""))
    return filtered[-_MAX_HISTORY_DAYS:]


def evaluate_quality_scores(
    *,
    persist_path: Optional[Path] = None,
    history_path: Optional[Path] = None,
    outcome_store: Optional[PrOutcomeStore] = None,
    now_utc: Optional[datetime] = None,
    tz_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Runs all 12 deterministic CodeClap analyzers and aggregates real-world PR outcomes."""
    global _cached_snapshot
    settings = get_settings()
    eff_tz = (tz_name or settings.quality_eval_timezone or "Asia/Kolkata").strip()
    start_mono = time.perf_counter()

    sast = SASTScanner()
    mcp = MCPAgentSecurityScanner()
    deps = DependencyAuditor()
    sanitizer = CodeSanitizer(
        entropy_threshold=settings.entropy_threshold,
        scan_secrets=True,
        scan_pii=False,
    )
    guard = PromptGuard()
    sweeper = IntentArtifactSweeper()
    auditor = TestHealthAuditor()
    slop = AISlopDetector()
    arch = RepoArchitecturalLinter()
    drift = SchemaContractDriftDetector()

    categories: List[Dict[str, Any]] = [
        _score_category(
            "security",
            "Security",
            [
                "SASTScanner",
                "MCPAgentSecurityScanner",
                "IaC Scanner",
                "DependencyAuditor",
                "CodeSanitizer (DLP)",
                "PromptGuard",
            ],
            SECURITY_CASES,
            lambda c: _detect_security(c, sast, mcp, deps, sanitizer, guard),
        ),
        _score_category(
            "logging",
            "Logging",
            ["IntentArtifactSweeper", "Complexity & Smells"],
            LOGGING_CASES,
            lambda c: _detect_logging(c, sweeper),
        ),
        _score_category(
            "testing",
            "Testing",
            ["TestHealthAuditor", "AISlopDetector (branch tests)"],
            TESTING_CASES,
            lambda c: _detect_testing(c, auditor, slop),
        ),
        _score_category(
            "architecture",
            "Architecture & Quality",
            ["RepoArchitecturalLinter", "SchemaContractDriftDetector", "AISlopDetector"],
            ARCHITECTURE_CASES,
            lambda c: _detect_architecture(c, arch, drift, slop),
        ),
    ]

    duration_ms = round((time.perf_counter() - start_mono) * 1000.0, 2)
    calc_dt = now_utc or datetime.now(timezone.utc)
    if calc_dt.tzinfo is None:
        calc_dt = calc_dt.replace(tzinfo=timezone.utc)
    next_dt = compute_next_nightly_run(calc_dt, eff_tz)

    pr_store = outcome_store or get_pr_outcome_store()
    rw_all = pr_store.aggregate(window_days=None, now_utc=calc_dt)
    rw_30d = pr_store.aggregate(window_days=30, now_utc=calc_dt)
    real_world: Dict[str, Any] = {
        "available": rw_all["total_labeled"] > 0,
        "data_source": "live_customer_pr_outcomes",
        "status": rw_all["status"],
        "min_sample_threshold": rw_all["min_sample_threshold"],
        "total_labeled": rw_all["total_labeled"],
        "total_labeled_30d": rw_30d["total_labeled"],
        "categories": rw_all["categories"],
        "rolling_30d": rw_30d["categories"],
        "methodology": (
            "Aggregated from human-labeled PR finding outcomes across the full CodeClap reviewer "
            "(incl. LLM + cross-model inversion + all scanners): accepted=TP, dismissed=FP, "
            "missed=FN. Zero synthetic or extrapolated counts."
        ),
    }

    snapshot: Dict[str, Any] = {
        "available": True,
        "data_source": "live_analyzer_benchmark",
        "methodology": (
            "Executed live across CodeClap's 12 deterministic production engines (Security, "
            "Logging, Testing, and Architecture & Quality) against a versioned labeled corpus."
        ),
        "pipeline_coverage": {
            "deterministic_engines_evaluated": 12,
            "llm_engine_included": False,
            "llm_opt_in_enabled": bool(settings.quality_eval_include_llm),
            "note": (
                "Deterministic engines are benchmarked nightly with zero token spend. "
                "End-to-end LLM + cross-model review quality is measured separately via "
                "real-world human-labeled PR outcomes below."
            ),
        },
        "engine_version": settings.app_version,
        "corpus_version": CORPUS_VERSION,
        "schedule": f"Daily at 00:05 ({eff_tz})",
        "timezone": eff_tz,
        "calculated_at": calc_dt.isoformat(),
        "calculated_at_local": _format_local_ts(calc_dt, eff_tz),
        "next_run_at": next_dt.isoformat(),
        "next_run_at_local": _format_local_ts(next_dt, eff_tz),
        "duration_ms": duration_ms,
        "total_samples": sum(c["samples_evaluated"] for c in categories),
        "categories": categories,
        "real_world": real_world,
    }

    hist_file = _resolve_history_path(scores_path=persist_path, history_path=history_path)
    updated_history = _append_history_entry(_load_history(hist_file), snapshot, eff_tz)
    snapshot["history"] = updated_history

    disk_path = _resolve_scores_path(persist_path=persist_path)
    if disk_path is not None:
        try:
            _save_snapshot_atomic(snapshot, disk_path)
        except Exception as exc:
            logger.warning("Failed to persist quality scores snapshot (%s)", type(exc).__name__)
    if hist_file is not None:
        try:
            if not hist_file.is_symlink():
                hist_file.parent.mkdir(parents=True, exist_ok=True)
                tmp = (
                    hist_file.parent
                    / f".{hist_file.name}.{os.getpid()}.{threading.get_ident()}.tmp"
                )
                fd = os.open(
                    str(tmp),
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    os.write(fd, json.dumps(updated_history, indent=2).encode("utf-8"))
                finally:
                    os.close(fd)
                os.replace(str(tmp), str(hist_file))
        except Exception as exc:
            logger.warning("Failed to persist quality history (%s)", type(exc).__name__)

    with _mem_lock:
        _cached_snapshot = snapshot
    logger.info(
        "AUDIT quality_scores_calculated corpus=%s rw_labeled=%d duration_ms=%.2f ts=%s",
        CORPUS_VERSION,
        rw_all["total_labeled"],
        duration_ms,
        snapshot["calculated_at"],
    )
    return snapshot


def get_latest_quality_scores(
    *,
    persist_path: Optional[Path] = None,
    auto_compute_if_missing: bool = True,
) -> Dict[str, Any]:
    """Returns the latest persisted live quality scores snapshot (never fake data)."""
    with _mem_lock:
        if _cached_snapshot is not None:
            return _cached_snapshot

    disk_path = _resolve_scores_path(persist_path=persist_path)
    if disk_path is not None:
        loaded = _load_snapshot(disk_path)
        if loaded is not None:
            if loaded.get("corpus_version") == CORPUS_VERSION:
                _set_cached_snapshot(loaded)
                return loaded

    if auto_compute_if_missing:
        return evaluate_quality_scores(persist_path=persist_path)

    return {
        "available": False,
        "data_source": "live_analyzer_benchmark",
        "calculated_at": None,
        "calculated_at_local": None,
        "next_run_at": None,
        "categories": [],
        "message": "Nightly evaluation has not run yet.",
    }


def _set_cached_snapshot(snap: Dict[str, Any]) -> None:
    global _cached_snapshot
    with _mem_lock:
        _cached_snapshot = snap


def reset_quality_scores_cache() -> None:
    global _cached_snapshot
    with _mem_lock:
        _cached_snapshot = None


async def nightly_quality_eval_loop(stop_event: asyncio.Event) -> None:
    """Computes live F1 and Recall right after 12:00 AM (00:05) every night."""
    settings = get_settings()
    tz_name = settings.quality_eval_timezone
    disk_path = _resolve_scores_path()
    loaded = _load_snapshot(disk_path) if disk_path is not None else None
    if loaded is None or loaded.get("corpus_version") != CORPUS_VERSION:
        try:
            await asyncio.to_thread(evaluate_quality_scores)
        except Exception as exc:
            logger.error("Initial quality score evaluation failed (%s)", type(exc).__name__)

    while not stop_event.is_set():
        now_utc = datetime.now(timezone.utc)
        next_utc = compute_next_nightly_run(now_utc, get_settings().quality_eval_timezone)
        wait_seconds = max(1.0, (next_utc - now_utc).total_seconds())
        logger.info(
            "Next nightly quality evaluation scheduled for %s (in %.0fs)",
            _format_local_ts(next_utc, tz_name),
            wait_seconds,
        )
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=wait_seconds)
            break
        except asyncio.TimeoutError:
            pass
        try:
            await asyncio.to_thread(evaluate_quality_scores)
        except Exception as exc:
            logger.error("Nightly quality score evaluation failed (%s)", type(exc).__name__)
