"""Strict Role.ADMIN FastAPI router for billing, subscriptions, 24x7 telemetry, and alerts."""

import json
import logging
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.admin.alerts import AlertEngine, get_alert_engine, verify_stripe_signature
from app.admin.models import (
    AdminAuditEntry,
    AlertRecord,
    AlertStatus,
    PaymentCreateRequest,
    PaymentRecord,
    PaymentStatus,
    SubscriptionCreateRequest,
    SubscriptionRecord,
    SubscriptionStatus,
    SubscriptionStatusUpdateRequest,
)
from app.admin.monitor import PerformanceMonitor, get_performance_monitor
from app.admin.store import AdminOperationsStore, get_admin_store
from app.auth.models import AuthenticatedUser, Role
from app.auth.rbac import require_role
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/admin", tags=["Admin Operations & Billing"])


_STRIPE_ORG_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_STRIPE_WEBHOOK_BYTES = 1_048_576


def _set_no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _circuit_breakers_from_request(request: Request) -> Optional[Dict[str, Dict[str, Any]]]:
    registry = getattr(request.app.state, "service_registry", None)
    if registry is None:
        return None
    try:
        return registry.health_snapshot()
    except Exception:
        return None


@router.get("/overview", dependencies=[Depends(check_api_rate_limit)])
async def get_admin_overview(
    request: Request,
    response: Response,
    window_seconds: int = Query(default=300, ge=10, le=86_400),
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    monitor: PerformanceMonitor = Depends(get_performance_monitor),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> Dict[str, Any]:
    _set_no_store(response)
    settings = get_settings()
    breakers = _circuit_breakers_from_request(request)
    all_alerts = await alerts.evaluate_all(
        monitor=monitor,
        store=store,
        settings=settings,
        circuit_breakers=breakers,
        window_seconds=window_seconds,
    )
    active_alerts = [
        a.model_dump(mode="json") for a in all_alerts if a.status != AlertStatus.RESOLVED
    ]
    return {
        "admin_email": user.email,
        "performance": monitor.snapshot(window_seconds=window_seconds),
        "billing": store.billing_summary(),
        "circuit_breakers": breakers or {},
        "active_alerts": active_alerts,
        "alerts_total": len(all_alerts),
        "recent_audit": [a.model_dump(mode="json") for a in store.list_audit_logs(limit=20)],
        "config": {
            "payments_enabled": settings.payments_enabled,
            "webhook_configured": bool(
                settings.admin_alert_webhook_url
                and settings.admin_alert_webhook_url.get_secret_value().strip()
            ),
            "monitor_background_enabled": settings.admin_monitor_enabled,
            "error_rate_threshold_pct": settings.admin_alert_error_rate_pct,
            "p95_latency_threshold_ms": settings.admin_alert_p95_latency_ms,
        },
    }


@router.get("/performance", dependencies=[Depends(check_api_rate_limit)])
async def get_performance_metrics(
    response: Response,
    window_seconds: int = Query(default=300, ge=10, le=86_400),
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    monitor: PerformanceMonitor = Depends(get_performance_monitor),
) -> Dict[str, Any]:
    del user
    _set_no_store(response)
    return monitor.snapshot(window_seconds=window_seconds)


@router.get(
    "/subscriptions",
    response_model=List[SubscriptionRecord],
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_subscriptions(
    response: Response,
    status_filter: Optional[SubscriptionStatus] = Query(default=None, alias="status"),
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> List[SubscriptionRecord]:
    del user
    _set_no_store(response)
    return store.list_subscriptions(status=status_filter)


@router.post(
    "/subscriptions",
    response_model=SubscriptionRecord,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def create_subscription(
    req: SubscriptionCreateRequest,
    response: Response,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> SubscriptionRecord:
    _set_no_store(response)
    rec = store.create_subscription(req)
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="subscription_created",
        target=f"{rec.subscription_id}:{rec.org_id}:{rec.plan_tier}",
    )
    logger.info(
        "AUDIT admin_subscription_created actor=%s sub=%s", user.user_id, rec.subscription_id
    )
    await alerts.evaluate_all(store=store)
    return rec


@router.put(
    "/subscriptions/{subscription_id}/status",
    response_model=SubscriptionRecord,
    dependencies=[Depends(check_api_rate_limit)],
)
async def update_subscription_status(
    subscription_id: str,
    req: SubscriptionStatusUpdateRequest,
    response: Response,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> SubscriptionRecord:
    _set_no_store(response)
    updated = store.update_subscription_status(subscription_id, req.status)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Subscription '{subscription_id}' not found",
        )
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="subscription_status_updated",
        target=f"{subscription_id}->{req.status.value}",
    )
    await alerts.evaluate_all(store=store)
    return updated


@router.get(
    "/payments",
    response_model=List[PaymentRecord],
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_payments(
    response: Response,
    status_filter: Optional[PaymentStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> List[PaymentRecord]:
    del user
    _set_no_store(response)
    return store.list_payments(status=status_filter, limit=limit)


@router.post(
    "/payments",
    response_model=PaymentRecord,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_api_rate_limit)],
)
async def record_payment(
    req: PaymentCreateRequest,
    response: Response,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> PaymentRecord:
    _set_no_store(response)
    rec, created = store.record_payment(req)
    if created:
        store.record_audit(
            actor_user_id=user.user_id,
            actor_email=user.email,
            action="payment_recorded",
            target=f"{rec.payment_id}:{rec.org_id}:{rec.status.value}",
        )
        await alerts.evaluate_all(store=store)
    else:
        response.status_code = status.HTTP_200_OK
    return rec


@router.post("/webhooks/stripe", include_in_schema=True)
async def stripe_billing_webhook(
    request: Request,
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> Dict[str, Any]:
    """Fail-closed Stripe billing webhook verified by HMAC-SHA256 + timestamp replay guard."""
    settings = get_settings()
    secret = (
        settings.stripe_webhook_secret.get_secret_value().strip()
        if settings.stripe_webhook_secret
        else ""
    )
    if not settings.payments_enabled or not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Stripe payments webhook is disabled or unconfigured.",
        )

    raw_body = await request.body()
    if len(raw_body) > _MAX_STRIPE_WEBHOOK_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Stripe webhook payload exceeds maximum allowed size.",
        )
    sig_header = request.headers.get("stripe-signature", "")
    ok, reason = verify_stripe_signature(raw_body, sig_header, secret)
    if not ok:
        logger.warning("AUDIT stripe_webhook_rejected reason=%s", reason)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Stripe webhook signature.",
        )

    try:
        event = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON webhook payload.",
        ) from exc

    if not isinstance(event, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    event_id = str(event.get("id") or "")
    event_type = str(event.get("type") or "")
    obj = ((event.get("data") or {}).get("object")) if isinstance(event.get("data"), dict) else {}
    if not isinstance(obj, dict):
        obj = {}

    if event_type in ("invoice.payment_succeeded", "invoice.payment_failed"):
        raw_org_id = str(obj.get("customer") or "unknown-org")
        sanitized_org = _STRIPE_ORG_SAFE_RE.sub("-", raw_org_id).strip("-")[:64]
        safe_org_id = (
            sanitized_org if (sanitized_org and sanitized_org[0].isalnum()) else "stripe-org"
        )
        raw_amount = (
            obj.get("amount_paid") if event_type.endswith("succeeded") else obj.get("amount_due")
        )
        amount = (
            int(raw_amount)
            if isinstance(raw_amount, int) and not isinstance(raw_amount, bool) and raw_amount >= 0
            else 0
        )
        currency = str(obj.get("currency") or "USD").upper()[:3]
        if len(currency) != 3 or not currency.isalpha():
            currency = "USD"
        pay_status = (
            PaymentStatus.SUCCEEDED if event_type.endswith("succeeded") else PaymentStatus.FAILED
        )
        req = PaymentCreateRequest(
            subscription_id=str(obj.get("subscription") or "")[:64] or None,
            org_id=safe_org_id,
            amount_cents=amount,
            currency=currency,
            status=pay_status,
            provider="stripe",
            external_invoice_id=str(obj.get("id") or "")[:128] or None,
            external_event_id=event_id[:128] or None,
            masked_payment_method="Stripe Invoice",
            failure_reason="Invoice payment failed" if pay_status == PaymentStatus.FAILED else None,
        )
        rec, created = store.record_payment(req)
        if created:
            store.record_audit(
                actor_user_id="stripe-webhook",
                actor_email="stripe@webhook.local",
                action=f"stripe_{event_type.replace('.', '_')}",
                target=f"{rec.payment_id}:{rec.org_id}:{rec.status.value}",
            )
            await alerts.evaluate_all(store=store)
        return {"status": "processed" if created else "duplicate", "payment_id": rec.payment_id}

    return {"status": "ignored", "event_type": event_type}


@router.get(
    "/alerts",
    response_model=List[AlertRecord],
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_alerts(
    request: Request,
    response: Response,
    status_filter: Optional[AlertStatus] = Query(default=None, alias="status"),
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    monitor: PerformanceMonitor = Depends(get_performance_monitor),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> List[AlertRecord]:
    del user
    _set_no_store(response)
    await alerts.evaluate_all(
        monitor=monitor,
        store=store,
        circuit_breakers=_circuit_breakers_from_request(request),
    )
    return alerts.list_alerts(status=status_filter)


@router.post(
    "/alerts/{alert_id}/acknowledge",
    response_model=AlertRecord,
    dependencies=[Depends(check_api_rate_limit)],
)
async def acknowledge_alert(
    alert_id: str,
    response: Response,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> AlertRecord:
    _set_no_store(response)
    updated = alerts.acknowledge(alert_id, actor_email=user.email)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="alert_acknowledged",
        target=alert_id,
    )
    return updated


@router.post(
    "/alerts/{alert_id}/resolve",
    response_model=AlertRecord,
    dependencies=[Depends(check_api_rate_limit)],
)
async def resolve_alert(
    alert_id: str,
    response: Response,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> AlertRecord:
    _set_no_store(response)
    updated = alerts.resolve(alert_id)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="alert_resolved",
        target=alert_id,
    )
    return updated


@router.get(
    "/audit-logs",
    response_model=List[AdminAuditEntry],
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_audit_logs(
    response: Response,
    limit: int = Query(default=100, ge=1, le=500),
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> List[AdminAuditEntry]:
    del user
    _set_no_store(response)
    return store.list_audit_logs(limit=limit)
