"""Privacy-safe human-labeled customer PR finding outcome store for real-world F1 & Recall.

Label semantics (zero invented TN or synthetic inflation):
- `accepted`  -> True Positive  (TP): reviewer accepted/fixed a CodeClap finding.
- `dismissed` -> False Positive (FP): reviewer dismissed a CodeClap finding as incorrect/noise.
- `missed`    -> False Negative (FN): reviewer reported a real defect CodeClap missed.

Privacy & security:
- Stores keyed HMAC-SHA256 actor pseudonyms (`pseudonymize_email`), NEVER raw emails or source code.
- Deduplicates/updates labels idempotently by `(review_id, category, finding_id)` when `finding_id`
  is supplied so correcting a label never double-counts.
- Atomic persistence (`O_NOFOLLOW`, `0600`, `os.replace`, symlink & size guards).
"""

import json
import logging
import os
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.analytics.models import pseudonymize_email
from app.core.config import get_settings
from app.security.sanitizer import get_cached_sanitizer

logger = logging.getLogger(__name__)

EVAL_CATEGORIES: Tuple[Tuple[str, str], ...] = (
    ("security", "Security"),
    ("logging", "Logging"),
    ("testing", "Testing"),
)
_VALID_CATEGORIES = frozenset({"security", "logging", "testing"})
_VALID_OUTCOMES = frozenset({"accepted", "dismissed", "missed"})
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_MAX_FILE_BYTES = 10_485_760  # 10 MB
_MAX_RECORDS = 50_000


class PrOutcomeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: str = Field(..., pattern=r"^(security|logging|testing)$")
    outcome: str = Field(..., pattern=r"^(accepted|dismissed|missed)$")
    finding_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    note: Optional[str] = Field(default=None, max_length=300)

    @field_validator("finding_id")
    @classmethod
    def check_finding_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        if not _SAFE_ID_RE.fullmatch(cleaned):
            raise ValueError("Invalid finding_id format.")
        return cleaned


class AdminPrOutcomeInput(PrOutcomeInput):
    review_id: str = Field(..., min_length=1, max_length=64)

    @field_validator("review_id")
    @classmethod
    def check_review_id(cls, v: str) -> str:
        cleaned = v.strip()
        if not _SAFE_ID_RE.fullmatch(cleaned):
            raise ValueError("Invalid review_id format.")
        return cleaned


class PrOutcomeRecord(BaseModel):
    outcome_id: str
    review_id: str
    category: str
    outcome: str  # accepted | dismissed | missed
    finding_id: Optional[str] = None
    actor_pseudonym: str = ""
    note: Optional[str] = None
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _resolve_store_path(*, persist_path: Optional[Path] = None) -> Optional[Path]:
    if persist_path is not None:
        return persist_path
    settings = get_settings()
    if settings.environment.strip().lower() == "test":
        return None
    raw = (settings.pr_outcomes_path or "").strip()
    return Path(raw) if raw else None


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class PrOutcomeStore:
    """Thread-safe bounded store of human-labeled PR finding outcomes."""

    def __init__(
        self,
        *,
        max_records: int = _MAX_RECORDS,
        persist_path: Optional[Path] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._max_records = max(1, max_records)
        self._persist_path = persist_path
        self._records: List[PrOutcomeRecord] = []
        self._loaded_from_disk = False

    def _effective_path(self) -> Optional[Path]:
        return _resolve_store_path(persist_path=self._persist_path)

    def _load_unlocked(self) -> None:
        if self._loaded_from_disk:
            return
        self._loaded_from_disk = True
        path = self._effective_path()
        if path is None or not path.exists() or path.is_symlink() or not path.is_file():
            return
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                logger.warning("Ignoring oversized PR outcomes file.")
                return
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                return
            loaded: List[PrOutcomeRecord] = []
            for item in raw[-self._max_records :]:
                if not isinstance(item, dict):
                    continue
                if (
                    item.get("category") not in _VALID_CATEGORIES
                    or item.get("outcome") not in _VALID_OUTCOMES
                ):
                    continue
                loaded.append(PrOutcomeRecord.model_validate(item))
            self._records = loaded
        except Exception as exc:
            logger.warning("Failed to load PR outcomes file (%s)", type(exc).__name__)

    def _save_unlocked(self) -> None:
        path = self._effective_path()
        if path is None:
            return
        try:
            if path.is_symlink():
                logger.warning("Refusing to write PR outcomes through symlink.")
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            body = json.dumps(
                [r.model_dump(mode="json") for r in self._records],
                separators=(",", ":"),
            ).encode("utf-8")
            fd = os.open(
                str(tmp),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.write(fd, body)
            finally:
                os.close(fd)
            os.replace(str(tmp), str(path))
        except Exception as exc:
            logger.warning("Failed to persist PR outcomes (%s)", type(exc).__name__)

    def record_outcome(
        self,
        *,
        review_id: str,
        category: str,
        outcome: str,
        actor_email: Optional[str] = None,
        finding_id: Optional[str] = None,
        note: Optional[str] = None,
        recorded_at: Optional[datetime] = None,
    ) -> Tuple[PrOutcomeRecord, bool]:
        """Records or updates a finding outcome. Returns (record, created_bool)."""
        if category not in _VALID_CATEGORIES:
            raise ValueError("category must be one of: security, logging, testing.")
        if outcome not in _VALID_OUTCOMES:
            raise ValueError("outcome must be one of: accepted, dismissed, missed.")
        safe_review = review_id.strip()
        if not _SAFE_ID_RE.fullmatch(safe_review):
            raise ValueError("Invalid review_id format.")
        safe_finding = finding_id.strip() if (finding_id and finding_id.strip()) else None
        if safe_finding and not _SAFE_ID_RE.fullmatch(safe_finding):
            raise ValueError("Invalid finding_id format.")
        san = get_cached_sanitizer()
        sanitized_note = san.sanitize_metadata(note) if note else None
        safe_note = (sanitized_note[:300] or None) if sanitized_note else None
        pseudo = pseudonymize_email(actor_email) if actor_email else ""
        ts = _ensure_utc(recorded_at or datetime.now(timezone.utc))

        with self._lock:
            self._load_unlocked()
            if safe_finding is not None:
                for idx, existing in enumerate(self._records):
                    if (
                        existing.review_id == safe_review
                        and existing.category == category
                        and existing.finding_id == safe_finding
                    ):
                        updated = existing.model_copy(
                            update={
                                "outcome": outcome,
                                "actor_pseudonym": pseudo or existing.actor_pseudonym,
                                "note": safe_note,
                                "recorded_at": ts,
                            }
                        )
                        self._records[idx] = updated
                        self._save_unlocked()
                        return updated, False

            rec = PrOutcomeRecord(
                outcome_id=f"out-{uuid.uuid4().hex[:10]}",
                review_id=safe_review,
                category=category,
                outcome=outcome,
                finding_id=safe_finding,
                actor_pseudonym=pseudo,
                note=safe_note,
                recorded_at=ts,
            )
            self._records.append(rec)
            if len(self._records) > self._max_records:
                self._records = self._records[-self._max_records :]
            self._save_unlocked()
            return rec, True

    def aggregate(
        self,
        *,
        window_days: Optional[int] = None,
        min_samples: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Computes real-world TP/FP/FN, Precision, Recall, and F1 with zero fabricated data."""
        cfg_min = min_samples if min_samples is not None else get_settings().pr_eval_min_samples
        eval_now = _ensure_utc(now_utc or datetime.now(timezone.utc))
        cutoff = (eval_now - timedelta(days=window_days)) if window_days is not None else None

        with self._lock:
            self._load_unlocked()
            items = list(self._records)

        if cutoff is not None:
            items = [r for r in items if _ensure_utc(r.recorded_at) >= cutoff]

        categories: List[Dict[str, Any]] = []
        total_all = 0
        for cat_id, label in EVAL_CATEGORIES:
            cat_items = [r for r in items if r.category == cat_id]
            tp = sum(1 for r in cat_items if r.outcome == "accepted")
            fp = sum(1 for r in cat_items if r.outcome == "dismissed")
            fn = sum(1 for r in cat_items if r.outcome == "missed")
            total = tp + fp + fn
            total_all += total
            precision: Optional[float] = (tp / (tp + fp)) if (tp + fp) > 0 else None
            recall: Optional[float] = (tp / (tp + fn)) if (tp + fn) > 0 else None
            f1: Optional[float] = (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else None
            if total == 0:
                cat_status = "collecting_data"
            elif total < cfg_min:
                cat_status = "low_confidence"
            else:
                cat_status = "measured"
            categories.append(
                {
                    "category": cat_id,
                    "label": label,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "total_labeled": total,
                    "precision": round(precision, 4) if precision is not None else None,
                    "recall": round(recall, 4) if recall is not None else None,
                    "f1": round(f1, 4) if f1 is not None else None,
                    "precision_pct": round(precision * 100.0, 2) if precision is not None else None,
                    "recall_pct": round(recall * 100.0, 2) if recall is not None else None,
                    "f1_pct": round(f1 * 100.0, 2) if f1 is not None else None,
                    "low_confidence": 0 < total < cfg_min,
                    "status": cat_status,
                }
            )

        if total_all == 0:
            overall_status = "collecting_data"
        elif total_all < cfg_min:
            overall_status = "low_confidence"
        else:
            overall_status = "measured"

        return {
            "window_days": window_days,
            "total_labeled": total_all,
            "min_sample_threshold": cfg_min,
            "status": overall_status,
            "categories": categories,
        }

    def count(self) -> int:
        with self._lock:
            self._load_unlocked()
            return len(self._records)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()
            self._loaded_from_disk = True


_outcome_store_instance: Optional[PrOutcomeStore] = None
_outcome_store_lock = threading.Lock()


def get_pr_outcome_store() -> PrOutcomeStore:
    global _outcome_store_instance
    if _outcome_store_instance is None:
        with _outcome_store_lock:
            if _outcome_store_instance is None:
                _outcome_store_instance = PrOutcomeStore()
    return _outcome_store_instance
