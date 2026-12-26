"""Nightly live F1 and Recall evaluator powered EXCLUSIVELY by real customer PR outcomes.

Zero fake, hardcoded, synthetic, or mock data:
- Computes TP (accepted), FP (dismissed), FN (missed), Precision, Recall, and F1 solely from
  human-labeled PR finding outcomes stored in `PrOutcomeStore`.
- When no real labeled outcomes exist for a category, its scores are strictly `null` (`None`)
  and `status` is `"collecting_data"` — never substituted with placeholder or fixture numbers.
- Persists snapshots and a 90-day rolling history atomically (`O_NOFOLLOW`, `0600`, `os.replace`)
  and recalculates every night after 12:00 AM (`00:05` in `QUALITY_EVAL_TIMEZONE`).
"""

import asyncio
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[misc,assignment]

from app.core.config import get_settings
from app.evals.pr_outcomes import PrOutcomeStore, get_pr_outcome_store

logger = logging.getLogger(__name__)

_DATA_SOURCE = "live_customer_pr_outcomes"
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


def _write_json_atomic(payload: Any, path: Path) -> None:
    if path.is_symlink():
        logger.warning("Refusing to write quality evaluation file through symlink.")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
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
        if not isinstance(data, dict) or data.get("data_source") != _DATA_SOURCE:
            return None
        if not isinstance(data.get("categories"), list) or not data.get("calculated_at"):
            return None
        return data
    except Exception as exc:
        logger.warning("Failed to load quality scores snapshot (%s)", type(exc).__name__)
        return None


def _load_history(path: Optional[Path]) -> List[Dict[str, Any]]:
    if path is None or not path.exists() or path.is_symlink() or not path.is_file():
        return []
    try:
        if path.stat().st_size > _MAX_SNAPSHOT_BYTES:
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        return (
            [
                d
                for d in data
                if isinstance(d, dict) and "total_labeled" in d and "benchmark" not in d
            ]
            if isinstance(data, list)
            else []
        )
    except Exception as exc:
        logger.warning("Failed to load quality history (%s)", type(exc).__name__)
        return []


def _append_history_entry(
    history: List[Dict[str, Any]], snapshot: Dict[str, Any], tz_name: str
) -> List[Dict[str, Any]]:
    calc_dt = datetime.fromisoformat(str(snapshot["calculated_at"]).replace("Z", "+00:00"))
    date_key = calc_dt.astimezone(_resolve_tz(tz_name)).date().isoformat()
    cats = {c["category"]: c for c in (snapshot.get("categories") or []) if isinstance(c, dict)}
    entry: Dict[str, Any] = {
        "date": date_key,
        "calculated_at": snapshot["calculated_at"],
        "total_labeled": int(snapshot.get("total_labeled") or 0),
        "scores": {
            cat: {
                "f1_pct": cats.get(cat, {}).get("f1_pct"),
                "recall_pct": cats.get(cat, {}).get("recall_pct"),
                "precision_pct": cats.get(cat, {}).get("precision_pct"),
                "total_labeled": cats.get(cat, {}).get("total_labeled", 0),
            }
            for cat in ("security", "logging", "testing")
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
    """Calculates live F1 & Recall solely from real human-labeled customer PR outcomes."""
    global _cached_snapshot
    settings = get_settings()
    eff_tz = (tz_name or settings.quality_eval_timezone or "Asia/Kolkata").strip()
    start_mono = time.perf_counter()

    calc_dt = now_utc or datetime.now(timezone.utc)
    if calc_dt.tzinfo is None:
        calc_dt = calc_dt.replace(tzinfo=timezone.utc)
    next_dt = compute_next_nightly_run(calc_dt, eff_tz)

    pr_store = outcome_store or get_pr_outcome_store()
    all_time = pr_store.aggregate(window_days=None, now_utc=calc_dt)
    rolling_30d = pr_store.aggregate(window_days=30, now_utc=calc_dt)
    duration_ms = round((time.perf_counter() - start_mono) * 1000.0, 2)

    snapshot: Dict[str, Any] = {
        "available": all_time["total_labeled"] > 0,
        "status": all_time["status"],
        "data_source": _DATA_SOURCE,
        "methodology": (
            "Calculated strictly from real human-labeled customer PR finding outcomes "
            "(accepted=TP, dismissed=FP, missed=FN) across Security, Logging, and Testing. "
            "No hardcoded, mock, synthetic, or extrapolated data is ever used."
        ),
        "engine_version": settings.app_version,
        "schedule": f"Daily at 00:05 ({eff_tz})",
        "timezone": eff_tz,
        "calculated_at": calc_dt.isoformat(),
        "calculated_at_local": _format_local_ts(calc_dt, eff_tz),
        "next_run_at": next_dt.isoformat(),
        "next_run_at_local": _format_local_ts(next_dt, eff_tz),
        "duration_ms": duration_ms,
        "min_sample_threshold": all_time["min_sample_threshold"],
        "total_labeled": all_time["total_labeled"],
        "total_labeled_30d": rolling_30d["total_labeled"],
        "categories": all_time["categories"],
        "rolling_30d": rolling_30d["categories"],
    }

    hist_file = _resolve_history_path(scores_path=persist_path, history_path=history_path)
    updated_history = _append_history_entry(_load_history(hist_file), snapshot, eff_tz)
    snapshot["history"] = updated_history

    disk_path = _resolve_scores_path(persist_path=persist_path)
    if disk_path is not None:
        try:
            _write_json_atomic(snapshot, disk_path)
        except Exception as exc:
            logger.warning("Failed to persist quality scores snapshot (%s)", type(exc).__name__)
    if hist_file is not None:
        try:
            _write_json_atomic(updated_history, hist_file)
        except Exception as exc:
            logger.warning("Failed to persist quality history (%s)", type(exc).__name__)

    with _mem_lock:
        _cached_snapshot = snapshot
    logger.info(
        "AUDIT quality_scores_calculated source=%s total_labeled=%d duration_ms=%.2f ts=%s",
        _DATA_SOURCE,
        all_time["total_labeled"],
        duration_ms,
        snapshot["calculated_at"],
    )
    return snapshot


def get_latest_quality_scores(
    *,
    persist_path: Optional[Path] = None,
    auto_compute_if_missing: bool = True,
) -> Dict[str, Any]:
    """Returns the latest persisted live PR outcome scores (never fake/hardcoded data)."""
    with _mem_lock:
        if _cached_snapshot is not None:
            return _cached_snapshot

    disk_path = _resolve_scores_path(persist_path=persist_path)
    if disk_path is not None:
        loaded = _load_snapshot(disk_path)
        if loaded is not None:
            _set_cached_snapshot(loaded)
            return loaded

    if auto_compute_if_missing:
        return evaluate_quality_scores(persist_path=persist_path)

    return {
        "available": False,
        "status": "collecting_data",
        "data_source": _DATA_SOURCE,
        "calculated_at": None,
        "calculated_at_local": None,
        "next_run_at": None,
        "total_labeled": 0,
        "total_labeled_30d": 0,
        "categories": [],
        "rolling_30d": [],
        "history": [],
        "message": "No live customer PR finding outcomes recorded yet.",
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
    """Computes live customer PR F1 and Recall right after 12:00 AM (00:05) every night."""
    settings = get_settings()
    tz_name = settings.quality_eval_timezone
    disk_path = _resolve_scores_path()
    loaded = _load_snapshot(disk_path) if disk_path is not None else None
    if loaded is None:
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
