"""Optional background 24x7 alert monitor loop managed by FastAPI lifespan."""

import asyncio
import logging

from app.admin.alerts import get_alert_engine
from app.core.config import get_settings

logger = logging.getLogger(__name__)


async def monitor_loop(stop_event: asyncio.Event) -> None:
    """Continuously evaluates performance, billing, and breaker rules until stop_event is set."""
    engine = get_alert_engine()
    while not stop_event.is_set():
        try:
            await engine.evaluate_all()
        except Exception as exc:
            logger.error("24x7 admin monitor cycle failed (%s)", type(exc).__name__)
        interval = max(5, get_settings().admin_monitor_interval_seconds)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=float(interval))
        except asyncio.TimeoutError:
            continue
