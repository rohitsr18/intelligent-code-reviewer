"""Thread-safe evaluation-gated enterprise adapter lifecycle registry."""

import re
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from app.core.config import Settings
from app.tuning.models import (
    AdapterEvalMetrics,
    AdapterStatus,
    EnterpriseAdapterRecord,
    EvaluationGateResult,
)

_ENDPOINT_MODEL_RE = re.compile(r"^projects/[A-Za-z0-9-]+/locations/[a-z0-9-]+/endpoints/[0-9]+\Z")


def evaluate_adapter_metrics(
    metrics: AdapterEvalMetrics,
    settings: Settings,
) -> EvaluationGateResult:
    """Checks candidate adapter metrics against strict production promotion thresholds."""
    reasons: List[str] = []
    if metrics.precision < settings.vertex_adapter_min_precision:
        reasons.append(
            f"precision {metrics.precision:.3f} < threshold {settings.vertex_adapter_min_precision:.3f}"
        )
    if metrics.recall < settings.vertex_adapter_min_recall:
        reasons.append(
            f"recall {metrics.recall:.3f} < threshold {settings.vertex_adapter_min_recall:.3f}"
        )
    if metrics.schema_validity < settings.vertex_adapter_min_schema_validity:
        reasons.append(
            f"schema_validity {metrics.schema_validity:.3f} < threshold {settings.vertex_adapter_min_schema_validity:.3f}"
        )
    if metrics.p95_latency_ms > settings.vertex_adapter_max_latency_ms:
        reasons.append(
            f"p95_latency_ms {metrics.p95_latency_ms:.1f} > threshold {settings.vertex_adapter_max_latency_ms:.1f}"
        )
    return EvaluationGateResult(passed=(len(reasons) == 0), reasons=reasons, metrics=metrics)


class AdapterRegistry:
    """Manages enterprise tuned adapter lifecycle, promotion gates, active routing, and rollback."""

    def __init__(self, max_adapters: int = 200) -> None:
        self._lock = threading.RLock()
        self._max_adapters = max(10, int(max_adapters))
        self._adapters: Dict[str, EnterpriseAdapterRecord] = {}
        self._active_by_scope: Dict[Tuple[str, str], str] = {}

    def _scope_key(self, sdk_domain: str, language: str) -> Tuple[str, str]:
        return (sdk_domain.strip().lower(), language.strip().lower())

    def register(self, record: EnterpriseAdapterRecord) -> EnterpriseAdapterRecord:
        with self._lock:
            if (
                len(self._adapters) >= self._max_adapters
                and record.adapter_id not in self._adapters
            ):
                raise ValueError("Adapter registry capacity reached")
            self._adapters[record.adapter_id] = record
            return record

    def get(self, adapter_id: str) -> Optional[EnterpriseAdapterRecord]:
        with self._lock:
            rec = self._adapters.get(adapter_id)
            return rec.model_copy(deep=True) if rec else None

    def list_all(self, *, language: Optional[str] = None) -> List[EnterpriseAdapterRecord]:
        lang_filter = (language or "").strip().lower()
        with self._lock:
            items = [
                rec.model_copy(deep=True)
                for rec in self._adapters.values()
                if not lang_filter or rec.language.lower() == lang_filter
            ]
        return sorted(items, key=lambda r: r.created_at, reverse=True)

    def record_evaluation(
        self, adapter_id: str, result: EvaluationGateResult
    ) -> EnterpriseAdapterRecord:
        with self._lock:
            rec = self._adapters.get(adapter_id)
            if not rec:
                raise KeyError(f"Adapter '{adapter_id}' not found")
            rec.eval_result = result
            rec.status = AdapterStatus.EVALUATING if result.passed else AdapterStatus.FAILED
            rec.updated_at = datetime.now(timezone.utc)
            return rec.model_copy(deep=True)

    def promote(self, adapter_id: str, *, approver_user_id: str) -> EnterpriseAdapterRecord:
        with self._lock:
            rec = self._adapters.get(adapter_id)
            if not rec:
                raise KeyError(f"Adapter '{adapter_id}' not found")
            if not rec.eval_result or not rec.eval_result.passed:
                raise ValueError("Adapter cannot be promoted without a passing evaluation gate")
            if rec.status not in (
                AdapterStatus.EVALUATING,
                AdapterStatus.DEPRECATED,
                AdapterStatus.ROLLED_BACK,
            ):
                raise ValueError(f"Adapter in status '{rec.status.value}' cannot be promoted")
            if not rec.vertex_endpoint_model or not _ENDPOINT_MODEL_RE.fullmatch(
                rec.vertex_endpoint_model
            ):
                raise ValueError(
                    "Adapter is missing a valid Vertex AI endpoint model resource name"
                )

            scope = self._scope_key(rec.sdk_domain, rec.language)
            prev_id = self._active_by_scope.get(scope)
            if prev_id and prev_id != adapter_id and prev_id in self._adapters:
                prev = self._adapters[prev_id]
                prev.status = AdapterStatus.DEPRECATED
                prev.updated_at = datetime.now(timezone.utc)
                rec.previous_active_adapter_id = prev_id

            rec.status = AdapterStatus.ACTIVE
            rec.approved_by = approver_user_id
            rec.updated_at = datetime.now(timezone.utc)
            self._active_by_scope[scope] = adapter_id
            return rec.model_copy(deep=True)

    def rollback(self, adapter_id: str) -> EnterpriseAdapterRecord:
        with self._lock:
            rec = self._adapters.get(adapter_id)
            if not rec:
                raise KeyError(f"Adapter '{adapter_id}' not found")
            scope = self._scope_key(rec.sdk_domain, rec.language)
            rec.status = AdapterStatus.ROLLED_BACK
            rec.updated_at = datetime.now(timezone.utc)

            if self._active_by_scope.get(scope) == adapter_id:
                del self._active_by_scope[scope]
                prev_id = rec.previous_active_adapter_id
                if prev_id and prev_id in self._adapters:
                    prev = self._adapters[prev_id]
                    if prev.eval_result and prev.eval_result.passed and prev.vertex_endpoint_model:
                        prev.status = AdapterStatus.ACTIVE
                        prev.updated_at = datetime.now(timezone.utc)
                        self._active_by_scope[scope] = prev_id
            return rec.model_copy(deep=True)

    def get_active_endpoint_model(self, *, sdk_domain: str, language: str) -> Optional[str]:
        """Returns active Vertex endpoint resource name strictly if promoted and valid; else None."""
        scope = self._scope_key(sdk_domain, language)
        with self._lock:
            active_id = self._active_by_scope.get(scope)
            if not active_id:
                return None
            rec = self._adapters.get(active_id)
            if (
                not rec
                or rec.status != AdapterStatus.ACTIVE
                or not rec.vertex_endpoint_model
                or not _ENDPOINT_MODEL_RE.fullmatch(rec.vertex_endpoint_model)
            ):
                return None
            return rec.vertex_endpoint_model
