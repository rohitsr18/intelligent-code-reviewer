"""Live USD FX rate fetcher with strict SSRF-safe allowlists, validation, TTL cache,
and durable last-recorded-rate persistence.

Uses hardcoded HTTPS endpoints only (zero user-controlled URLs, no redirects, strict TLS):
1. Primary:  https://open.er-api.com/v6/latest/USD
2. Fallback: https://api.frankfurter.dev/v1/latest?base=USD

Guarantees:
- Never drops back to static baseline rates after a live rate has been recorded — even across
  server restarts or feed outages — by persisting the last recorded live snapshot atomically
  to disk (`FX_LAST_KNOWN_PATH`).
- Preserves each currency's last recorded live rate when a fallback feed omits that currency.
- Uses static baseline rates ONLY on a fresh cold start when no live rate has ever been recorded.
"""

import json
import logging
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_PRIMARY_FX_URL = "https://open.er-api.com/v6/latest/USD"
_FALLBACK_FX_URL = "https://api.frankfurter.dev/v1/latest?base=USD"
_FETCH_TIMEOUT_SECONDS = 3.5
_MIN_RATE = Decimal("0.0001")
_MAX_RATE = Decimal("1000000")
_MAX_SNAPSHOT_BYTES = 65_536
_SAFE_TS_RE = re.compile(r"^[A-Za-z0-9,:\s+./-]{4,40}$")
_ALLOWED_SOURCES = frozenset({"live_open_er_api", "live_frankfurter"})


@dataclass(frozen=True)
class FxSnapshot:
    rates: Dict[str, str]
    source: str  # live_open_er_api | live_frankfurter | baseline_fallback
    is_live: bool
    stale: bool
    updated_at: Optional[str]


_cache_lock = threading.Lock()
_cached_snapshot: Optional[FxSnapshot] = None
_cached_expires_mono: float = 0.0
_last_live_snapshot: Optional[FxSnapshot] = None


def _sanitize_timestamp(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    return cleaned if _SAFE_TS_RE.fullmatch(cleaned) else None


def _validate_rates_map(
    raw_rates: Any,
    baseline_rates: Dict[str, str],
    *,
    previous_rates: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, str]]:
    """Filters and strictly validates FX rates against allowlisted ISO currency codes.

    Seeds missing/omitted currencies from `previous_rates` (last recorded live values) before
    falling back to `baseline_rates`, so partial fallback feeds never silently reset currencies.
    """
    if not isinstance(raw_rates, dict):
        return None
    merged: Dict[str, str] = dict(baseline_rates)
    if previous_rates:
        for cc, prev_val in previous_rates.items():
            if cc in baseline_rates and cc != "USD":
                merged[cc] = prev_val
    merged["USD"] = "1.00"
    accepted = 0
    for code, raw_val in raw_rates.items():
        if not isinstance(code, str):
            continue
        cc = code.strip().upper()
        if cc == "USD" or cc not in baseline_rates:
            continue
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float, str)):
            continue
        if isinstance(raw_val, float) and not math.isfinite(raw_val):
            continue
        try:
            dec = Decimal(str(raw_val)).normalize()
        except (InvalidOperation, ValueError):
            continue
        if not dec.is_finite() or dec < _MIN_RATE or dec > _MAX_RATE:
            continue
        quantized = dec.quantize(Decimal("0.000001")).normalize()
        merged[cc] = format(quantized, "f")
        accepted += 1
    return merged if accepted >= 5 else None


def _resolve_persist_path(
    *, persist_path: Optional[Path] = None, allow_in_test: bool = False
) -> Optional[Path]:
    if persist_path is not None:
        return persist_path
    settings = get_settings()
    if settings.environment.strip().lower() == "test" and not allow_in_test:
        return None
    raw = (settings.fx_last_known_path or "").strip()
    return Path(raw) if raw else None


def _load_persisted_snapshot(baseline_rates: Dict[str, str], *, path: Path) -> Optional[FxSnapshot]:
    """Safely loads the last recorded live FX snapshot from disk (no symlinks, size-bounded)."""
    try:
        if not path.exists() or path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _MAX_SNAPSHOT_BYTES:
            logger.warning("Ignoring oversized persisted FX snapshot file.")
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return None
        source = str(payload.get("source") or "")
        if source not in _ALLOWED_SOURCES:
            return None
        validated = _validate_rates_map(payload.get("rates"), baseline_rates)
        if validated is None:
            return None
        return FxSnapshot(
            rates=validated,
            source=source,
            is_live=True,
            stale=True,
            updated_at=_sanitize_timestamp(payload.get("updated_at")),
        )
    except Exception as exc:
        logger.warning("Failed to load persisted FX snapshot (%s)", type(exc).__name__)
        return None


def _save_persisted_snapshot(snapshot: FxSnapshot, *, path: Path) -> None:
    """Atomically saves a live FX snapshot to disk with owner-only permissions (0600)."""
    if snapshot.source not in _ALLOWED_SOURCES or not snapshot.is_live:
        return
    try:
        if path.is_symlink():
            logger.warning("Refusing to write FX snapshot through symlink.")
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        body = json.dumps(
            {
                "source": snapshot.source,
                "updated_at": snapshot.updated_at,
                "rates": snapshot.rates,
            },
            sort_keys=True,
        ).encode("utf-8")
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
    except Exception as exc:
        logger.warning("Failed to persist FX snapshot (%s)", type(exc).__name__)


def _fetch_json_https(url: str) -> Optional[Dict[str, Any]]:
    try:
        with httpx.Client(
            timeout=_FETCH_TIMEOUT_SECONDS,
            follow_redirects=False,
            verify=True,
            headers={"Accept": "application/json", "User-Agent": "codeClap-fx/1.0"},
        ) as client:
            resp = client.get(url)
            if resp.status_code != 200:
                logger.warning("Live FX endpoint returned HTTP %s", resp.status_code)
                return None
            payload = resp.json()
            return payload if isinstance(payload, dict) else None
    except Exception as exc:
        logger.warning("Live FX fetch failed (%s)", type(exc).__name__)
        return None


def fetch_live_fx_snapshot(
    baseline_rates: Dict[str, str],
    *,
    fetcher: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    previous_rates: Optional[Dict[str, str]] = None,
) -> Optional[FxSnapshot]:
    """Queries allowlisted HTTPS FX feeds and returns a validated snapshot or None."""
    get_json = fetcher or _fetch_json_https

    primary = get_json(_PRIMARY_FX_URL)
    if primary and primary.get("result") == "success":
        validated = _validate_rates_map(
            primary.get("rates"), baseline_rates, previous_rates=previous_rates
        )
        if validated is not None:
            ts = _sanitize_timestamp(primary.get("time_last_update_utc"))
            return FxSnapshot(
                rates=validated,
                source="live_open_er_api",
                is_live=True,
                stale=False,
                updated_at=ts,
            )

    fallback = get_json(_FALLBACK_FX_URL)
    if fallback:
        validated = _validate_rates_map(
            fallback.get("rates"), baseline_rates, previous_rates=previous_rates
        )
        if validated is not None:
            ts = _sanitize_timestamp(fallback.get("date"))
            return FxSnapshot(
                rates=validated,
                source="live_frankfurter",
                is_live=True,
                stale=False,
                updated_at=ts,
            )

    return None


def get_effective_fx_snapshot(
    baseline_rates: Dict[str, str],
    *,
    force_refresh: bool = False,
    fetcher: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    persist_path: Optional[Path] = None,
) -> FxSnapshot:
    """Returns cached live FX rates, always preserving the last recorded live rate on error."""
    global _cached_snapshot, _cached_expires_mono, _last_live_snapshot

    settings = get_settings()
    env_is_test = settings.environment.strip().lower() == "test"
    live_allowed = settings.live_fx_enabled and (not env_is_test or fetcher is not None)
    disk_path = _resolve_persist_path(persist_path=persist_path)

    if not live_allowed:
        if disk_path is not None:
            persisted = _load_persisted_snapshot(baseline_rates, path=disk_path)
            if persisted is not None:
                return persisted
        return FxSnapshot(
            rates=dict(baseline_rates),
            source="baseline_fallback",
            is_live=False,
            stale=False,
            updated_at=None,
        )

    now_mono = time.monotonic()
    with _cache_lock:
        if not force_refresh and _cached_snapshot is not None and now_mono < _cached_expires_mono:
            return _cached_snapshot
        if _last_live_snapshot is None and disk_path is not None:
            loaded = _load_persisted_snapshot(baseline_rates, path=disk_path)
            if loaded is not None:
                _last_live_snapshot = loaded
        prev_rates = _last_live_snapshot.rates if _last_live_snapshot is not None else None

    live = fetch_live_fx_snapshot(baseline_rates, fetcher=fetcher, previous_rates=prev_rates)
    ttl = float(max(60, settings.fx_cache_ttl_seconds))
    with _cache_lock:
        if live is not None:
            _cached_snapshot = live
            _last_live_snapshot = live
            _cached_expires_mono = time.monotonic() + ttl
            if disk_path is not None:
                _save_persisted_snapshot(live, path=disk_path)
            return live
        if _last_live_snapshot is not None:
            stale_snap = FxSnapshot(
                rates=_last_live_snapshot.rates,
                source=_last_live_snapshot.source,
                is_live=True,
                stale=True,
                updated_at=_last_live_snapshot.updated_at,
            )
            _cached_snapshot = stale_snap
            _cached_expires_mono = time.monotonic() + min(300.0, ttl)
            return stale_snap
        fallback_snap = FxSnapshot(
            rates=dict(baseline_rates),
            source="baseline_fallback",
            is_live=False,
            stale=False,
            updated_at=None,
        )
        _cached_snapshot = fallback_snap
        _cached_expires_mono = time.monotonic() + min(120.0, ttl)
        return fallback_snap


def reset_fx_cache() -> None:
    """Clears in-memory FX caches (used by tests)."""
    global _cached_snapshot, _cached_expires_mono, _last_live_snapshot
    with _cache_lock:
        _cached_snapshot = None
        _cached_expires_mono = 0.0
        _last_live_snapshot = None
