"""24x7 Alert Engine, SSRF-safe webhook dispatcher, and Stripe webhook HMAC verification."""

import hashlib
import hmac
import ipaddress
import logging
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from app.admin.models import AlertRecord, AlertSeverity, AlertStatus
from app.admin.monitor import PerformanceMonitor, get_performance_monitor
from app.admin.store import AdminOperationsStore, get_admin_store
from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)


def verify_stripe_signature(
    raw_body: bytes,
    sig_header: str,
    secret: str,
    *,
    tolerance_seconds: int = 300,
    now_ts: Optional[int] = None,
) -> Tuple[bool, str]:
    """Verifies Stripe-Signature header (`t=...,v1=...`) with constant-time HMAC and replay guard."""
    if not secret or not sig_header:
        return False, "missing_secret_or_signature"
    parts: Dict[str, List[str]] = {}
    for item in sig_header.split(","):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        parts.setdefault(k.strip(), []).append(v.strip())
    ts_list = parts.get("t") or []
    v1_list = parts.get("v1") or []
    if not ts_list or not v1_list:
        return False, "malformed_signature_header"
    try:
        ts_int = int(ts_list[0])
    except ValueError:
        return False, "invalid_timestamp"

    current = int(now_ts if now_ts is not None else time.time())
    if abs(current - ts_int) > tolerance_seconds:
        return False, "timestamp_out_of_tolerance"

    signed_payload = f"{ts_int}.".encode("ascii") + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    if any(hmac.compare_digest(expected, cand) for cand in v1_list):
        return True, "ok"
    return False, "signature_mismatch"


def _is_safe_alert_webhook_url(raw_url: str, allowed_hosts: List[str]) -> bool:
    if not raw_url:
        return False
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.port not in (None, 443):
        return False
    host = parsed.hostname.lower()
    if host not in {h.strip().lower() for h in allowed_hosts if h.strip()}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            return False
    except ValueError:
        pass
    return True


class AlertEngine:
    """Evaluates 24x7 SLA, billing, and circuit-breaker alerts with cooldown deduplication."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._alerts: Dict[str, AlertRecord] = {}
        self._last_notified_at: Dict[str, float] = {}

    def _upsert_alert(
        self,
        *,
        alert_key: str,
        category: str,
        severity: AlertSeverity,
        title: str,
        message: str,
        metadata: Dict[str, Any],
        cooldown_seconds: int,
    ) -> Tuple[AlertRecord, bool]:
        """Creates or updates an alert; returns (record, should_notify)."""
        now_dt = datetime.now(timezone.utc)
        now_mono = time.monotonic()
        with self._lock:
            existing = next(
                (
                    a
                    for a in self._alerts.values()
                    if a.alert_key == alert_key and a.status != AlertStatus.RESOLVED
                ),
                None,
            )
            if existing is not None:
                updated = existing.model_copy(
                    update={
                        "severity": severity,
                        "message": message,
                        "metadata": metadata,
                        "updated_at": now_dt,
                    }
                )
                self._alerts[existing.alert_id] = updated
                last_sent = self._last_notified_at.get(alert_key, 0.0)
                should_notify = (now_mono - last_sent) >= cooldown_seconds
                if should_notify:
                    self._last_notified_at[alert_key] = now_mono
                return updated, should_notify

            rec = AlertRecord(
                alert_id=f"alt-{uuid.uuid4().hex[:10]}",
                alert_key=alert_key,
                category=category,
                severity=severity,
                status=AlertStatus.ACTIVE,
                title=title,
                message=message,
                metadata=metadata,
                created_at=now_dt,
                updated_at=now_dt,
            )
            self._alerts[rec.alert_id] = rec
            self._last_notified_at[alert_key] = now_mono
            return rec, True

    def _auto_resolve_absent(self, active_keys: set) -> None:
        now_dt = datetime.now(timezone.utc)
        with self._lock:
            for aid, rec in list(self._alerts.items()):
                if rec.status != AlertStatus.RESOLVED and rec.alert_key not in active_keys:
                    self._alerts[aid] = rec.model_copy(
                        update={
                            "status": AlertStatus.RESOLVED,
                            "resolved_at": now_dt,
                            "updated_at": now_dt,
                        }
                    )

    async def _dispatch_notification(self, alert: AlertRecord, settings: Settings) -> None:
        logger.warning(
            "AUDIT ADMIN_ALERT id=%s key=%s severity=%s category=%s title=%s",
            alert.alert_id,
            alert.alert_key,
            alert.severity.value,
            alert.category,
            alert.title,
        )
        raw_url = (
            settings.admin_alert_webhook_url.get_secret_value().strip()
            if settings.admin_alert_webhook_url
            else ""
        )
        if not raw_url:
            return
        if not _is_safe_alert_webhook_url(raw_url, settings.admin_alert_allowed_hosts):
            logger.error("Rejected unsafe ADMIN_ALERT_WEBHOOK_URL (SSRF/allowlist guard).")
            return
        payload = {
            "text": f"[{alert.severity.value.upper()}] {alert.title}: {alert.message}",
            "alert_id": alert.alert_id,
            "category": alert.category,
            "severity": alert.severity.value,
        }
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                await client.post(raw_url, json=payload)
        except Exception as exc:
            logger.error("Failed to deliver admin alert webhook (%s)", type(exc).__name__)

    async def evaluate_all(
        self,
        *,
        monitor: Optional[PerformanceMonitor] = None,
        store: Optional[AdminOperationsStore] = None,
        settings: Optional[Settings] = None,
        circuit_breakers: Optional[Dict[str, Dict[str, Any]]] = None,
        window_seconds: int = 300,
    ) -> List[AlertRecord]:
        mon = monitor or get_performance_monitor()
        st = store or get_admin_store()
        cfg = settings or get_settings()
        perf = mon.snapshot(window_seconds=window_seconds)
        billing = st.billing_summary()
        cooldown = cfg.admin_alert_cooldown_seconds

        triggered_keys: set = set()
        to_notify: List[AlertRecord] = []

        # 1. High 5xx error rate
        if perf["total_requests"] >= 5 and perf["error_rate_pct"] >= cfg.admin_alert_error_rate_pct:
            key = "perf:high_error_rate"
            triggered_keys.add(key)
            rec, notify = self._upsert_alert(
                alert_key=key,
                category="performance",
                severity=AlertSeverity.CRITICAL,
                title="High Server Error Rate",
                message=(
                    f"5xx error rate is {perf['error_rate_pct']}% "
                    f"({perf['errors_5xx']}/{perf['total_requests']} requests in {window_seconds}s)."
                ),
                metadata={"error_rate_pct": perf["error_rate_pct"], "window_s": window_seconds},
                cooldown_seconds=cooldown,
            )
            if notify:
                to_notify.append(rec)

        # 2. High p95 latency
        if perf["total_requests"] >= 5 and perf["p95_latency_ms"] >= cfg.admin_alert_p95_latency_ms:
            key = "perf:high_p95_latency"
            triggered_keys.add(key)
            sev = (
                AlertSeverity.CRITICAL
                if perf["p95_latency_ms"] >= (cfg.admin_alert_p95_latency_ms * 2.5)
                else AlertSeverity.WARNING
            )
            rec, notify = self._upsert_alert(
                alert_key=key,
                category="performance",
                severity=sev,
                title="Elevated P95 Review Latency",
                message=(
                    f"P95 latency is {perf['p95_latency_ms']} ms "
                    f"(threshold {cfg.admin_alert_p95_latency_ms} ms)."
                ),
                metadata={"p95_latency_ms": perf["p95_latency_ms"]},
                cooldown_seconds=cooldown,
            )
            if notify:
                to_notify.append(rec)

        # 3. Failed payments
        if billing["payments_failed"] > 0:
            key = "billing:failed_payments"
            triggered_keys.add(key)
            rec, notify = self._upsert_alert(
                alert_key=key,
                category="billing",
                severity=AlertSeverity.CRITICAL,
                title="Failed Customer Payments Detected",
                message=f"{billing['payments_failed']} failed payment(s) require admin review.",
                metadata={"payments_failed": billing["payments_failed"]},
                cooldown_seconds=cooldown,
            )
            if notify:
                to_notify.append(rec)

        # 4. Past-due subscriptions
        if billing["subscriptions_past_due"] > 0:
            key = "billing:past_due_subscriptions"
            triggered_keys.add(key)
            rec, notify = self._upsert_alert(
                alert_key=key,
                category="billing",
                severity=AlertSeverity.WARNING,
                title="Past-Due Subscriptions",
                message=f"{billing['subscriptions_past_due']} subscription(s) are past due.",
                metadata={"subscription_ids": billing["past_due_subscription_ids"]},
                cooldown_seconds=cooldown,
            )
            if notify:
                to_notify.append(rec)

        # 5. Subscriptions expiring within 7 days
        if billing["subscriptions_expiring_7d"] > 0:
            key = "billing:expiring_subscriptions"
            triggered_keys.add(key)
            rec, notify = self._upsert_alert(
                alert_key=key,
                category="billing",
                severity=AlertSeverity.WARNING,
                title="Subscriptions Expiring Within 7 Days",
                message=f"{billing['subscriptions_expiring_7d']} active subscription(s) expire soon.",
                metadata={"subscription_ids": billing["expiring_subscription_ids"]},
                cooldown_seconds=cooldown,
            )
            if notify:
                to_notify.append(rec)

        # 6. Open microservice circuit breakers
        for svc_name, snap in (circuit_breakers or {}).items():
            if str(snap.get("state", "")).lower() == "open":
                key = f"infra:breaker_open:{svc_name}"
                triggered_keys.add(key)
                rec, notify = self._upsert_alert(
                    alert_key=key,
                    category="infra",
                    severity=AlertSeverity.CRITICAL,
                    title=f"Microservice Circuit Breaker Open: {svc_name}",
                    message=f"Downstream '{svc_name}' tripped its circuit breaker; traffic is failing fast.",
                    metadata=dict(snap),
                    cooldown_seconds=cooldown,
                )
                if notify:
                    to_notify.append(rec)

        self._auto_resolve_absent(triggered_keys)
        for alert in to_notify:
            await self._dispatch_notification(alert, cfg)
        return self.list_alerts()

    def list_alerts(self, *, status: Optional[AlertStatus] = None) -> List[AlertRecord]:
        with self._lock:
            items = list(self._alerts.values())
        if status is not None:
            items = [a for a in items if a.status == status]
        return sorted(items, key=lambda a: a.updated_at, reverse=True)

    def acknowledge(self, alert_id: str, actor_email: str) -> Optional[AlertRecord]:
        with self._lock:
            rec = self._alerts.get(alert_id)
            if rec is None:
                return None
            if rec.status == AlertStatus.RESOLVED:
                return rec
            updated = rec.model_copy(
                update={
                    "status": AlertStatus.ACKNOWLEDGED,
                    "acknowledged_by": actor_email,
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            self._alerts[alert_id] = updated
            return updated

    def resolve(self, alert_id: str) -> Optional[AlertRecord]:
        now_dt = datetime.now(timezone.utc)
        with self._lock:
            rec = self._alerts.get(alert_id)
            if rec is None:
                return None
            updated = rec.model_copy(
                update={
                    "status": AlertStatus.RESOLVED,
                    "resolved_at": now_dt,
                    "updated_at": now_dt,
                }
            )
            self._alerts[alert_id] = updated
            return updated

    def reset(self) -> None:
        with self._lock:
            self._alerts.clear()
            self._last_notified_at.clear()


_alert_engine_instance: Optional[AlertEngine] = None
_alert_lock = threading.Lock()


def get_alert_engine() -> AlertEngine:
    global _alert_engine_instance
    if _alert_engine_instance is None:
        with _alert_lock:
            if _alert_engine_instance is None:
                _alert_engine_instance = AlertEngine()
    return _alert_engine_instance
