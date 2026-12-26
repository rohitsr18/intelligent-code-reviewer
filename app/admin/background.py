"""Optional background 24x7 alert & trial billing monitor loop managed by FastAPI lifespan."""

import asyncio
import logging

from app.admin.alerts import get_alert_engine
from app.admin.store import get_admin_store
from app.core.config import get_settings

logger = logging.getLogger(__name__)


async def monitor_loop(stop_event: asyncio.Event) -> None:
    """Evaluates performance/billing alerts and due trial auto-charges (when PSP enabled)."""
    engine = get_alert_engine()
    store = get_admin_store()
    while not stop_event.is_set():
        settings = get_settings()
        try:
            # Only auto-run trial charges when live payments are enabled so dev previews
            # without PSP keys do not spuriously fail or cancel demo trials.
            if settings.payments_enabled:
                result = store.process_due_trial_charges(
                    seller_country_code=settings.billing_seller_country
                )
                if result["processed"] > 0:
                    logger.info(
                        "Trial billing cycle processed=%d succeeded=%d retried=%d canceled=%d",
                        result["processed"],
                        len(result["succeeded"]),
                        len(result["retried"]),
                        len(result["canceled"]),
                    )
            await engine.evaluate_all(store=store)
        except Exception as exc:
            logger.error("24x7 admin monitor cycle failed (%s)", type(exc).__name__)
        interval = max(5, settings.admin_monitor_interval_seconds)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=float(interval))
        except asyncio.TimeoutError:
            continue
