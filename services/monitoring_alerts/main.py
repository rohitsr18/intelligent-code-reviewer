"""24x7 Monitoring & Alerting Microservice — ring-buffer SLA metrics & SSRF-safe alerts.

Isolated from billing DB, LLM APIs, and source-code storage so alert storms or slow
notification webhooks can never degrade code reviews or public checkout.
"""

from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.admin.alerts import AlertEngine, get_alert_engine
from app.admin.models import AlertRecord, AlertStatus
from app.admin.monitor import PerformanceMonitor, get_performance_monitor
from app.admin.store import AdminOperationsStore
from app.core.config import get_settings
from app.microservices import ServiceRegistry, create_service_app, verify_internal_request


class MetricSampleRequest(BaseModel):
    method: str = Field(..., min_length=1, max_length=16)
    path: str = Field(..., min_length=1, max_length=256)
    status_code: int = Field(..., ge=100, le=599)
    latency_ms: float = Field(..., ge=0.0, le=600_000.0)


class AlertEvaluateRequest(BaseModel):
    window_seconds: int = Field(default=300, ge=10, le=86_400)
    circuit_breakers: Optional[Dict[str, Dict[str, Any]]] = None
    billing_summary: Optional[Dict[str, Any]] = None


class AlertAckRequest(BaseModel):
    actor_email: str = Field(..., min_length=1, max_length=254)


class _SummaryStoreShim(AdminOperationsStore):
    """Lightweight read-only shim allowing AlertEngine to evaluate remote billing summaries."""

    def __init__(self, remote_summary: Dict[str, Any]) -> None:
        super().__init__()
        self._remote = remote_summary

    def billing_summary(self, *, default_currency: str = "USD") -> Dict[str, Any]:
        del default_currency
        return self._remote


def create_app(
    *,
    monitor: Optional[PerformanceMonitor] = None,
    alerts: Optional[AlertEngine] = None,
    registry: Optional[ServiceRegistry] = None,
) -> FastAPI:
    reg = registry or ServiceRegistry()
    mon = monitor or get_performance_monitor()
    eng = alerts or get_alert_engine()

    mon_app = create_service_app(
        "monitoring-alerts",
        title="Code Sarathi — 24x7 Monitoring & Alerts Microservice",
        registry=reg,
    )

    @mon_app.post(
        "/internal/v1/metrics/record",
        status_code=status.HTTP_202_ACCEPTED,
        dependencies=[Depends(verify_internal_request)],
    )
    async def record_metric(req: MetricSampleRequest) -> Dict[str, str]:
        mon.record(req.method, req.path, req.status_code, req.latency_ms)
        return {"status": "recorded"}

    @mon_app.get(
        "/internal/v1/metrics/snapshot",
        dependencies=[Depends(verify_internal_request)],
    )
    async def metrics_snapshot(
        window_seconds: int = Query(default=300, ge=10, le=86_400),
    ) -> Dict[str, Any]:
        return mon.snapshot(window_seconds=window_seconds)

    @mon_app.post(
        "/internal/v1/alerts/evaluate",
        response_model=List[AlertRecord],
        dependencies=[Depends(verify_internal_request)],
    )
    async def evaluate_alerts(req: AlertEvaluateRequest) -> List[AlertRecord]:
        summary = req.billing_summary
        if summary is None:
            billing_client = reg.get("billing-tax")
            if billing_client is not None:
                try:
                    resp = await billing_client.get_json("/internal/v1/billing-summary")
                    if resp.status_code == 200:
                        summary = resp.json()
                except Exception:
                    summary = None
        store_obj = _SummaryStoreShim(summary) if summary is not None else AdminOperationsStore()
        return await eng.evaluate_all(
            monitor=mon,
            store=store_obj,
            settings=get_settings(),
            circuit_breakers=req.circuit_breakers,
            window_seconds=req.window_seconds,
        )

    @mon_app.get(
        "/internal/v1/alerts",
        response_model=List[AlertRecord],
        dependencies=[Depends(verify_internal_request)],
    )
    async def list_alerts(
        status_filter: Optional[AlertStatus] = Query(default=None, alias="status"),
    ) -> List[AlertRecord]:
        return eng.list_alerts(status=status_filter)

    @mon_app.post(
        "/internal/v1/alerts/{alert_id}/acknowledge",
        response_model=AlertRecord,
        dependencies=[Depends(verify_internal_request)],
    )
    async def ack_alert(alert_id: str, req: AlertAckRequest) -> AlertRecord:
        updated = eng.acknowledge(alert_id, actor_email=req.actor_email)
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
        return updated

    @mon_app.post(
        "/internal/v1/alerts/{alert_id}/resolve",
        response_model=AlertRecord,
        dependencies=[Depends(verify_internal_request)],
    )
    async def resolve_alert(alert_id: str) -> AlertRecord:
        updated = eng.resolve(alert_id)
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
        return updated

    return mon_app


app = create_app()
