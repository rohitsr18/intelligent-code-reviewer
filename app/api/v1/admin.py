"""Strict Role.ADMIN FastAPI router for billing, subscriptions, 24x7 telemetry, and alerts."""

import json
import logging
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
    TaxQuoteRequest,
)
from app.admin.monitor import PerformanceMonitor, get_performance_monitor
from app.admin.payment_confirmation import process_stripe_webhook_event
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.tax import (
    TAX_DISCLAIMER,
    calculate_tax,
    get_country_tax_profile,
    list_country_tax_profiles,
)
from app.admin.user_auth import CustomerAuthStore, get_customer_auth_store
from app.api.v1.admin_auth import AdminActor, require_admin_permission
from app.core.config import get_settings
from app.core.rate_limiter import check_public_rate_limit
from app.evals.nightly_scores import evaluate_quality_scores
from app.evals.pr_outcomes import AdminPrOutcomeInput, PrOutcomeStore, get_pr_outcome_store

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/admin", tags=["Admin Operations & Billing"])


_MAX_STRIPE_WEBHOOK_BYTES = 1_048_576

_require_overview_dep = require_admin_permission("overview")
_require_billing_view_dep = require_admin_permission("billing_view")
_require_billing_dep = require_admin_permission("billing_manage")
_require_perf_dep = require_admin_permission("performance_manage")
_require_alerts_dep = require_admin_permission("alerts_manage")
_require_audit_dep = require_admin_permission("audit_view")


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


@router.get("/overview", dependencies=[Depends(check_public_rate_limit)])
async def get_admin_overview(
    request: Request,
    response: Response,
    window_seconds: int = Query(default=300, ge=10, le=86_400),
    user: AdminActor = Depends(_require_overview_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
    monitor: PerformanceMonitor = Depends(get_performance_monitor),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> Dict[str, Any]:
    _set_no_store(response)
    settings = get_settings()
    seller_country = settings.billing_seller_country.strip().upper()
    try:
        default_currency = get_country_tax_profile(seller_country).currency
    except ValueError:
        seller_country = "US"
        default_currency = "USD"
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
    recent_audit = (
        [a.model_dump(mode="json") for a in store.list_audit_logs(limit=20)]
        if "audit_view" in user.permissions
        else []
    )
    return {
        "admin_email": user.email,
        "admin_display_name": user.display_name,
        "access_role": user.access_role.value,
        "permissions": list(user.permissions),
        "performance": monitor.snapshot(window_seconds=window_seconds),
        "billing": store.billing_summary(default_currency=default_currency),
        "circuit_breakers": breakers or {},
        "active_alerts": active_alerts,
        "alerts_total": len(all_alerts),
        "recent_audit": recent_audit,
        "config": {
            "seller_country": seller_country,
            "default_currency": default_currency,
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


@router.get("/tax-profiles", dependencies=[Depends(check_public_rate_limit)])
async def get_tax_profiles(
    response: Response,
    user: AdminActor = Depends(_require_overview_dep),
) -> Dict[str, Any]:
    del user
    _set_no_store(response)
    settings = get_settings()
    seller_country = settings.billing_seller_country.strip().upper()
    return {
        "seller_country": seller_country,
        "profiles": list_country_tax_profiles(),
        "disclaimer": TAX_DISCLAIMER,
    }


@router.post("/tax-quote", dependencies=[Depends(check_public_rate_limit)])
async def quote_tax(
    req: TaxQuoteRequest,
    response: Response,
    user: AdminActor = Depends(_require_overview_dep),
) -> Dict[str, Any]:
    del user
    _set_no_store(response)
    settings = get_settings()
    return calculate_tax(
        subtotal_minor=req.subtotal_minor,
        country_code=req.country_code,
        seller_country_code=settings.billing_seller_country,
        customer_tax_id=req.customer_tax_id,
        is_b2b=req.is_b2b,
        tax_rate_override_bps=req.tax_rate_override_bps,
    )


@router.post("/quality-scores/recalculate", dependencies=[Depends(check_public_rate_limit)])
async def recalculate_quality_scores(
    response: Response,
    user: AdminActor = Depends(_require_perf_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> Dict[str, Any]:
    """Triggers an immediate live F1 & Recall evaluation across Security, Logging, and Testing."""
    _set_no_store(response)
    snap = evaluate_quality_scores()
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="quality_scores_recalculated",
        target=f"corpus={snap.get('corpus_version')}:ts={snap.get('calculated_at')}",
    )
    return snap


@router.post(
    "/quality-scores/outcomes",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_public_rate_limit)],
)
async def record_admin_pr_outcome(
    req: AdminPrOutcomeInput,
    response: Response,
    user: AdminActor = Depends(_require_perf_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
    outcome_store: PrOutcomeStore = Depends(get_pr_outcome_store),
) -> Dict[str, Any]:
    """Records a verified human-labeled PR finding outcome (accepted/dismissed/missed)."""
    _set_no_store(response)
    rec, created = outcome_store.record_outcome(
        review_id=req.review_id,
        category=req.category,
        outcome=req.outcome,
        actor_email=user.email,
        finding_id=req.finding_id,
        note=req.note,
    )
    if not created:
        response.status_code = status.HTTP_200_OK
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="quality_pr_outcome_recorded",
        target=f"{rec.review_id}:{rec.category}:{rec.outcome}:created={created}",
    )
    return {
        "outcome_id": rec.outcome_id,
        "review_id": rec.review_id,
        "category": rec.category,
        "outcome": rec.outcome,
        "finding_id": rec.finding_id,
        "updated": not created,
        "recorded_at": rec.recorded_at.isoformat(),
    }


@router.get("/quality-scores/outcomes", dependencies=[Depends(check_public_rate_limit)])
async def get_admin_pr_outcomes_summary(
    response: Response,
    window_days: Optional[int] = Query(default=None, ge=1, le=365),
    user: AdminActor = Depends(_require_perf_dep),
    outcome_store: PrOutcomeStore = Depends(get_pr_outcome_store),
) -> Dict[str, Any]:
    """Returns aggregate real-world customer PR F1/Recall counts (zero raw emails or code)."""
    del user
    _set_no_store(response)
    return outcome_store.aggregate(window_days=window_days)


@router.get("/performance", dependencies=[Depends(check_public_rate_limit)])
async def get_performance_metrics(
    response: Response,
    window_seconds: int = Query(default=300, ge=10, le=86_400),
    user: AdminActor = Depends(_require_overview_dep),
    monitor: PerformanceMonitor = Depends(get_performance_monitor),
) -> Dict[str, Any]:
    del user
    _set_no_store(response)
    return monitor.snapshot(window_seconds=window_seconds)


@router.get(
    "/subscriptions",
    response_model=List[SubscriptionRecord],
    dependencies=[Depends(check_public_rate_limit)],
)
async def list_subscriptions(
    response: Response,
    status_filter: Optional[SubscriptionStatus] = Query(default=None, alias="status"),
    user: AdminActor = Depends(_require_billing_view_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> List[SubscriptionRecord]:
    del user
    _set_no_store(response)
    return store.list_subscriptions(status=status_filter)


@router.post(
    "/subscriptions",
    response_model=SubscriptionRecord,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_public_rate_limit)],
)
async def create_subscription(
    req: SubscriptionCreateRequest,
    response: Response,
    user: AdminActor = Depends(_require_billing_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> SubscriptionRecord:
    _set_no_store(response)
    seller_country = get_settings().billing_seller_country
    rec = store.create_subscription(req, seller_country_code=seller_country)
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="subscription_created",
        target=(
            f"{rec.subscription_id}:{rec.org_id}:{rec.plan_tier}:"
            f"{rec.country_code}:{rec.currency}:{rec.total_with_tax_minor}"
        ),
    )
    logger.info(
        "AUDIT admin_subscription_created actor=%s sub=%s", user.user_id, rec.subscription_id
    )
    await alerts.evaluate_all(store=store)
    return rec


@router.put(
    "/subscriptions/{subscription_id}/status",
    response_model=SubscriptionRecord,
    dependencies=[Depends(check_public_rate_limit)],
)
async def update_subscription_status(
    subscription_id: str,
    req: SubscriptionStatusUpdateRequest,
    response: Response,
    user: AdminActor = Depends(_require_billing_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> SubscriptionRecord:
    _set_no_store(response)
    existing = store.get_subscription(subscription_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Subscription '{subscription_id}' not found",
        )
    if (
        req.status in (SubscriptionStatus.ACTIVE, SubscriptionStatus.TRIALING)
        and not existing.payment_confirmed
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Cannot unlock subscription before payment is confirmed by the payment gateway."
            ),
        )
    updated = store.update_subscription_status(subscription_id, req.status)
    assert updated is not None
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="subscription_status_updated",
        target=f"{subscription_id}->{req.status.value}",
    )
    await alerts.evaluate_all(store=store)
    return updated


@router.post(
    "/billing/process-due-trials",
    dependencies=[Depends(check_public_rate_limit)],
)
async def process_due_trials(
    response: Response,
    user: AdminActor = Depends(_require_billing_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> Dict[str, Any]:
    """Runs idempotent Day-8 auto-charges and 8h/24h/48h retries after Day 7 ends."""
    _set_no_store(response)
    settings = get_settings()
    result = store.process_due_trial_charges(
        seller_country_code=settings.billing_seller_country,
    )
    store.record_audit(
        actor_user_id=user.user_id,
        actor_email=user.email,
        action="admin_due_trials_processed",
        target=(
            f"processed={result['processed']}:ok={len(result['succeeded'])}:"
            f"retried={len(result['retried'])}:canceled={len(result['canceled'])}"
        ),
    )
    await alerts.evaluate_all(store=store)
    return result


@router.get(
    "/payments",
    response_model=List[PaymentRecord],
    dependencies=[Depends(check_public_rate_limit)],
)
async def list_payments(
    response: Response,
    status_filter: Optional[PaymentStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    user: AdminActor = Depends(_require_billing_view_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> List[PaymentRecord]:
    del user
    _set_no_store(response)
    return store.list_payments(status=status_filter, limit=limit)


@router.post(
    "/payments",
    response_model=PaymentRecord,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(check_public_rate_limit)],
)
async def record_payment(
    req: PaymentCreateRequest,
    response: Response,
    user: AdminActor = Depends(_require_billing_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
    alerts: AlertEngine = Depends(get_alert_engine),
) -> PaymentRecord:
    _set_no_store(response)
    seller_country = get_settings().billing_seller_country
    rec, created = store.record_payment(req, seller_country_code=seller_country)
    if created:
        store.record_audit(
            actor_user_id=user.user_id,
            actor_email=user.email,
            action="payment_recorded",
            target=(
                f"{rec.payment_id}:{rec.org_id}:{rec.status.value}:"
                f"{rec.country_code}:{rec.currency}:{rec.total_minor}"
            ),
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
    auth_store: CustomerAuthStore = Depends(get_customer_auth_store),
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

    return await process_stripe_webhook_event(
        event,
        store=store,
        alerts=alerts,
        auth_store=auth_store,
        settings=settings,
    )


@router.get(
    "/alerts",
    response_model=List[AlertRecord],
    dependencies=[Depends(check_public_rate_limit)],
)
async def list_alerts(
    request: Request,
    response: Response,
    status_filter: Optional[AlertStatus] = Query(default=None, alias="status"),
    user: AdminActor = Depends(_require_overview_dep),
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
    dependencies=[Depends(check_public_rate_limit)],
)
async def acknowledge_alert(
    alert_id: str,
    response: Response,
    user: AdminActor = Depends(_require_alerts_dep),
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
    dependencies=[Depends(check_public_rate_limit)],
)
async def resolve_alert(
    alert_id: str,
    response: Response,
    user: AdminActor = Depends(_require_alerts_dep),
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
    dependencies=[Depends(check_public_rate_limit)],
)
async def list_audit_logs(
    response: Response,
    limit: int = Query(default=100, ge=1, le=500),
    user: AdminActor = Depends(_require_audit_dep),
    store: AdminOperationsStore = Depends(get_admin_store),
) -> List[AdminAuditEntry]:
    del user
    _set_no_store(response)
    return store.list_audit_logs(limit=limit)
