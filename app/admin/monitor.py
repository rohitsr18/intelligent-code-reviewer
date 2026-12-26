"""24x7 bounded ring-buffer performance monitor and pure ASGI telemetry middleware."""

import re
import threading
import time
from collections import Counter, defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from starlette.types import ASGIApp, Message, Receive, Scope, Send

_UUID_SEG_RE = re.compile(
    r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)",
    re.IGNORECASE,
)
_ID_SEG_RE = re.compile(r"/(?:sess|adp|sub|pay|alt)-[0-9a-f]+(?=/|$)", re.IGNORECASE)


def normalize_metric_path(raw_path: str) -> str:
    """Bounds metric cardinality by normalizing UUID and resource-ID path segments."""
    path = raw_path.split("?", 1)[0][:120]
    path = _UUID_SEG_RE.sub("/{id}", path)
    path = _ID_SEG_RE.sub("/{id}", path)
    return path


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 2)


class PerformanceMonitor:
    """Zero-leak bounded ring buffer tracking rolling SLA, latency, and error metrics."""

    def __init__(self, max_samples: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._started_at = time.monotonic()
        self._samples: Deque[Tuple[float, str, str, int, float]] = deque(maxlen=max_samples)

    def record(self, method: str, path: str, status_code: int, latency_ms: float) -> None:
        norm_path = normalize_metric_path(path)
        ts = time.monotonic()
        with self._lock:
            self._samples.append(
                (ts, method.upper(), norm_path, int(status_code), float(latency_ms))
            )

    def snapshot(self, window_seconds: int = 300) -> Dict[str, Any]:
        safe_window = max(10, min(int(window_seconds), 86_400))
        now = time.monotonic()
        cutoff = now - safe_window
        with self._lock:
            recent = [s for s in self._samples if s[0] >= cutoff]
            buffer_len = len(self._samples)
            uptime_s = round(max(0.0, now - self._started_at), 1)

        total = len(recent)
        latencies = sorted(s[4] for s in recent)
        errors_5xx = sum(1 for s in recent if s[3] >= 500)
        errors_4xx = sum(1 for s in recent if 400 <= s[3] < 500)
        error_rate_pct = round((errors_5xx / total) * 100.0, 2) if total else 0.0
        availability_pct = round(100.0 - error_rate_pct, 2) if total else 100.0
        rpm = round((total / safe_window) * 60.0, 2) if safe_window else 0.0

        status_buckets: Counter = Counter()
        endpoint_lats: Dict[str, List[float]] = defaultdict(list)
        endpoint_errs: Counter = Counter()
        for _, method, path, code, lat in recent:
            status_buckets[f"{code // 100}xx"] += 1
            key = f"{method} {path}"
            endpoint_lats[key].append(lat)
            if code >= 500:
                endpoint_errs[key] += 1

        slow_endpoints: List[Dict[str, Any]] = []
        for key, vals in endpoint_lats.items():
            sv = sorted(vals)
            slow_endpoints.append(
                {
                    "endpoint": key,
                    "count": len(sv),
                    "errors_5xx": endpoint_errs[key],
                    "avg_latency_ms": round(sum(sv) / len(sv), 2),
                    "p95_latency_ms": _percentile(sv, 95),
                }
            )
        slow_endpoints.sort(key=lambda item: item["p95_latency_ms"], reverse=True)

        return {
            "window_seconds": safe_window,
            "total_requests": total,
            "requests_per_min": rpm,
            "errors_5xx": errors_5xx,
            "errors_4xx": errors_4xx,
            "error_rate_pct": error_rate_pct,
            "availability_pct": availability_pct,
            "avg_latency_ms": round(sum(latencies) / total, 2) if total else 0.0,
            "p50_latency_ms": _percentile(latencies, 50),
            "p95_latency_ms": _percentile(latencies, 95),
            "p99_latency_ms": _percentile(latencies, 99),
            "status_breakdown": dict(status_buckets),
            "top_slow_endpoints": slow_endpoints[:10],
            "uptime_seconds": uptime_s,
            "samples_in_buffer": buffer_len,
        }

    def reset(self) -> None:
        with self._lock:
            self._samples.clear()


class PerformanceTelemetryMiddleware:
    """Pure ASGI middleware recording API request latency and status without impacting throughput."""

    def __init__(self, app: ASGIApp, monitor: Optional[PerformanceMonitor] = None) -> None:
        self.app = app
        self._monitor = monitor

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if path.startswith("/static/") or path == "/favicon.ico":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET"))
        start = time.perf_counter()
        status_code = 500

        async def _send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            latency_ms = (time.perf_counter() - start) * 1000.0
            (self._monitor or get_performance_monitor()).record(
                method, path, status_code, latency_ms
            )


_monitor_instance: Optional[PerformanceMonitor] = None
_monitor_lock = threading.Lock()


def get_performance_monitor() -> PerformanceMonitor:
    global _monitor_instance
    if _monitor_instance is None:
        with _monitor_lock:
            if _monitor_instance is None:
                _monitor_instance = PerformanceMonitor()
    return _monitor_instance
