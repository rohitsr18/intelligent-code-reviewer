"""Admin Portal Microservice — isolated React Console (`apps/admin`) & Role.ADMIN BFF.

Enforces strict Role.ADMIN access on every `/api/v1/admin/*` route and delegates persistence,
tax math, telemetry, and alerting to `billing-tax` and `monitoring-alerts` via circuit breakers.
"""

import os
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from starlette.staticfiles import StaticFiles

from app.admin.models import (
    AlertStatus,
    PaymentCreateRequest,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionStatus,
    SubscriptionStatusUpdateRequest,
    TaxQuoteRequest,
)
from app.api.v1.admin_auth import AdminActor, auth_router, require_admin_permission
from app.core.config import get_settings
from app.core.rate_limiter import check_public_rate_limit
from app.microservices import (
    CircuitOpenError,
    ServiceCallError,
    ServiceRegistry,
    ServiceTimeoutError,
    create_service_app,
)

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
_INDEX_HTML = os.path.join(_STATIC_DIR, "index.html")


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


async def _require_admin(request: Request) -> AdminActor:
    return await require_admin_permission("overview", allow_microservice_headers=True)(request)


async def _require_billing_view(request: Request) -> AdminActor:
    return await require_admin_permission("billing_view", allow_microservice_headers=True)(request)


async def _require_billing_admin(request: Request) -> AdminActor:
    return await require_admin_permission("billing_manage", allow_microservice_headers=True)(
        request
    )


async def _require_alerts_admin(request: Request) -> AdminActor:
    return await require_admin_permission("alerts_manage", allow_microservice_headers=True)(request)


async def _require_audit_admin(request: Request) -> AdminActor:
    return await require_admin_permission("audit_view", allow_microservice_headers=True)(request)


def _require_client(reg: ServiceRegistry, name: str):
    client = reg.get(name)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Downstream service '{name}' is not configured.",
        )
    return client


async def _record_audit_best_effort(
    reg: ServiceRegistry,
    user: AdminActor,
    action: str,
    target: str,
) -> None:
    billing = reg.get("billing-tax")
    if billing is None:
        return
    try:
        await billing.post_json(
            "/internal/v1/audit-logs",
            {
                "actor_user_id": user.user_id,
                "actor_email": user.email,
                "action": action,
                "target": target,
            },
        )
    except Exception:
        pass


def create_app(*, registry: Optional[ServiceRegistry] = None) -> FastAPI:
    reg = registry or ServiceRegistry()
    admin_app = create_service_app(
        "admin-portal",
        title="Code Sarathi — Admin Operations Console Microservice",
        registry=reg,
    )
    admin_app.include_router(auth_router, prefix="/api/v1")

    if os.path.exists(_STATIC_DIR):
        admin_app.mount(
            "/static/admin-console", StaticFiles(directory=_STATIC_DIR), name="admin-static"
        )

    @admin_app.get("/", include_in_schema=False)
    @admin_app.get("/admin", include_in_schema=False)
    async def serve_admin_console():
        if os.path.exists(_INDEX_HTML):
            return FileResponse(
                _INDEX_HTML,
                media_type="text/html",
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Admin console bundle not found"},
        )

    @admin_app.get("/api/v1/admin/overview", dependencies=[Depends(check_public_rate_limit)])
    async def overview(
        response: Response,
        window_seconds: int = Query(default=300, ge=10, le=86_400),
        user: AdminActor = Depends(_require_admin),
    ) -> Dict[str, Any]:
        _no_store(response)
        billing_client = _require_client(reg, "billing-tax")
        try:
            summary_resp = await billing_client.get_json("/internal/v1/billing-summary")
            audit_resp = await billing_client.get_json(
                "/internal/v1/audit-logs", params={"limit": 20}
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if summary_resp.status_code != 200:
            raise HTTPException(status_code=summary_resp.status_code, detail=summary_resp.text)
        billing_summary = summary_resp.json()
        recent_audit = (
            audit_resp.json()
            if (audit_resp.status_code == 200 and "audit_view" in user.permissions)
            else []
        )

        perf_snapshot: Dict[str, Any] = {}
        active_alerts: List[Dict[str, Any]] = []
        alerts_total = 0
        mon_client = reg.get("monitoring-alerts")
        if mon_client is not None:
            try:
                p_resp = await mon_client.get_json(
                    "/internal/v1/metrics/snapshot",
                    params={"window_seconds": window_seconds},
                )
                if p_resp.status_code == 200:
                    perf_snapshot = p_resp.json()
                a_resp = await mon_client.post_json(
                    "/internal/v1/alerts/evaluate",
                    {
                        "window_seconds": window_seconds,
                        "billing_summary": billing_summary,
                        "circuit_breakers": reg.health_snapshot(),
                    },
                )
                if a_resp.status_code == 200:
                    all_alerts = a_resp.json()
                    alerts_total = len(all_alerts)
                    active_alerts = [a for a in all_alerts if a.get("status") != "resolved"]
            except Exception:
                pass

        cfg = get_settings()
        return {
            "admin_email": user.email,
            "admin_display_name": user.display_name,
            "access_role": user.access_role.value,
            "permissions": list(user.permissions),
            "performance": perf_snapshot,
            "billing": billing_summary,
            "circuit_breakers": reg.health_snapshot(),
            "active_alerts": active_alerts,
            "alerts_total": alerts_total,
            "recent_audit": recent_audit,
            "config": {
                "seller_country": billing_summary.get("seller_country", cfg.billing_seller_country),
                "default_currency": billing_summary.get("currency", "USD"),
                "payments_enabled": billing_summary.get("payments_enabled", cfg.payments_enabled),
                "webhook_configured": bool(
                    cfg.admin_alert_webhook_url
                    and cfg.admin_alert_webhook_url.get_secret_value().strip()
                ),
                "monitor_background_enabled": cfg.admin_monitor_enabled,
                "error_rate_threshold_pct": cfg.admin_alert_error_rate_pct,
                "p95_latency_threshold_ms": cfg.admin_alert_p95_latency_ms,
            },
        }

    @admin_app.get("/api/v1/admin/performance", dependencies=[Depends(check_public_rate_limit)])
    async def performance(
        response: Response,
        window_seconds: int = Query(default=300, ge=10, le=86_400),
        user: AdminActor = Depends(_require_admin),
    ) -> Dict[str, Any]:
        del user
        _no_store(response)
        mon = _require_client(reg, "monitoring-alerts")
        resp = await mon.get_json(
            "/internal/v1/metrics/snapshot", params={"window_seconds": window_seconds}
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @admin_app.get("/api/v1/admin/tax-profiles", dependencies=[Depends(check_public_rate_limit)])
    async def tax_profiles(
        response: Response,
        user: AdminActor = Depends(_require_admin),
    ) -> Dict[str, Any]:
        del user
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        resp = await billing.get_json("/internal/v1/tax-profiles")
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @admin_app.post("/api/v1/admin/tax-quote", dependencies=[Depends(check_public_rate_limit)])
    async def tax_quote(
        req: TaxQuoteRequest,
        response: Response,
        user: AdminActor = Depends(_require_admin),
    ) -> Dict[str, Any]:
        del user
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        resp = await billing.post_json("/internal/v1/tax-quote", req.model_dump(mode="json"))
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @admin_app.get("/api/v1/admin/subscriptions", dependencies=[Depends(check_public_rate_limit)])
    async def list_subscriptions(
        response: Response,
        status_filter: Optional[SubscriptionStatus] = Query(default=None, alias="status"),
        user: AdminActor = Depends(_require_billing_view),
    ) -> Any:
        del user
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        params = {"status": status_filter.value} if status_filter else None
        resp = await billing.get_json("/internal/v1/subscriptions", params=params)
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @admin_app.post(
        "/api/v1/admin/subscriptions",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def create_subscription(
        req: SubscriptionCreateRequest,
        response: Response,
        user: AdminActor = Depends(_require_billing_admin),
    ) -> Any:
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        resp = await billing.post_json("/internal/v1/subscriptions", req.model_dump(mode="json"))
        if resp.status_code not in (200, 201):
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        rec = resp.json()
        await _record_audit_best_effort(
            reg,
            user,
            "subscription_created",
            f"{rec.get('subscription_id')}:{rec.get('org_id')}:{rec.get('country_code')}:{rec.get('currency')}",
        )
        return rec

    @admin_app.put(
        "/api/v1/admin/subscriptions/{subscription_id}/status",
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def update_subscription_status(
        subscription_id: str,
        req: SubscriptionStatusUpdateRequest,
        response: Response,
        user: AdminActor = Depends(_require_billing_admin),
    ) -> Any:
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        resp = await billing.request(
            "PUT",
            f"/internal/v1/subscriptions/{subscription_id}/status",
            json_body=req.model_dump(mode="json"),
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        await _record_audit_best_effort(
            reg, user, "subscription_status_updated", f"{subscription_id}->{req.status.value}"
        )
        return resp.json()

    @admin_app.get("/api/v1/admin/payments", dependencies=[Depends(check_public_rate_limit)])
    async def list_payments(
        response: Response,
        status_filter: Optional[PaymentStatus] = Query(default=None, alias="status"),
        limit: int = Query(default=100, ge=1, le=500),
        user: AdminActor = Depends(_require_billing_view),
    ) -> Any:
        del user
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        params: Dict[str, Any] = {"limit": limit}
        if status_filter:
            params["status"] = status_filter.value
        resp = await billing.get_json("/internal/v1/payments", params=params)
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @admin_app.post(
        "/api/v1/admin/payments",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def record_payment(
        req: PaymentCreateRequest,
        response: Response,
        user: AdminActor = Depends(_require_billing_admin),
    ) -> Any:
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        resp = await billing.post_json("/internal/v1/payments", req.model_dump(mode="json"))
        if resp.status_code not in (200, 201):
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        response.status_code = resp.status_code
        rec = resp.json()
        await _record_audit_best_effort(
            reg,
            user,
            "payment_recorded",
            f"{rec.get('payment_id')}:{rec.get('org_id')}:{rec.get('status')}",
        )
        return rec

    @admin_app.get("/api/v1/admin/alerts", dependencies=[Depends(check_public_rate_limit)])
    async def list_alerts(
        response: Response,
        status_filter: Optional[AlertStatus] = Query(default=None, alias="status"),
        user: AdminActor = Depends(_require_admin),
    ) -> Any:
        del user
        _no_store(response)
        mon = _require_client(reg, "monitoring-alerts")
        params = {"status": status_filter.value} if status_filter else None
        resp = await mon.get_json("/internal/v1/alerts", params=params)
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @admin_app.post(
        "/api/v1/admin/alerts/{alert_id}/acknowledge",
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def ack_alert(
        alert_id: str,
        response: Response,
        user: AdminActor = Depends(_require_alerts_admin),
    ) -> Any:
        _no_store(response)
        mon = _require_client(reg, "monitoring-alerts")
        resp = await mon.post_json(
            f"/internal/v1/alerts/{alert_id}/acknowledge",
            {"actor_email": user.email},
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        await _record_audit_best_effort(reg, user, "alert_acknowledged", alert_id)
        return resp.json()

    @admin_app.post(
        "/api/v1/admin/alerts/{alert_id}/resolve",
        dependencies=[Depends(check_public_rate_limit)],
    )
    async def resolve_alert(
        alert_id: str,
        response: Response,
        user: AdminActor = Depends(_require_alerts_admin),
    ) -> Any:
        _no_store(response)
        mon = _require_client(reg, "monitoring-alerts")
        resp = await mon.post_json(f"/internal/v1/alerts/{alert_id}/resolve", {})
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        await _record_audit_best_effort(reg, user, "alert_resolved", alert_id)
        return resp.json()

    @admin_app.get("/api/v1/admin/audit-logs", dependencies=[Depends(check_public_rate_limit)])
    async def list_audit_logs(
        response: Response,
        limit: int = Query(default=100, ge=1, le=500),
        user: AdminActor = Depends(_require_audit_admin),
    ) -> Any:
        del user
        _no_store(response)
        billing = _require_client(reg, "billing-tax")
        resp = await billing.get_json("/internal/v1/audit-logs", params={"limit": limit})
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    return admin_app


app = create_app()
