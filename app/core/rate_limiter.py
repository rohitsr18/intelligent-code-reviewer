import threading
import time
from collections import OrderedDict
from typing import List

from fastapi import Depends, HTTPException, Request, status

from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.config import get_settings


class SimpleRateLimiter:
    """Bounded sliding-window in-memory rate limiter with LRU eviction.

    Note: For multi-replica Cloud Run production deployments, pair with Cloud Armor
    or a shared Redis store for globally consistent enforcement.
    """

    def __init__(self, window_seconds: int = 60, max_keys: int = 10_000) -> None:
        self.window_seconds = window_seconds
        self.max_keys = max(1, max_keys)
        self._history: "OrderedDict[str, List[float]]" = OrderedDict()
        self._lock = threading.Lock()

    def _evict_expired(self, cutoff: float) -> None:
        stale_keys = [
            k
            for k, timestamps in self._history.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for k in stale_keys:
            self._history.pop(k, None)

    def check_rate_limit(
        self,
        key: str,
        max_requests: int,
        cost: int = 1,
        max_keys: int = 0,
    ) -> int:
        safe_cost = max(1, int(cost))
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            effective_max_keys = max(1, max_keys) if max_keys > 0 else self.max_keys
            if max_keys > 0:
                self.max_keys = effective_max_keys

            if len(self._history) >= effective_max_keys:
                self._evict_expired(cutoff)

            existing = self._history.get(key)
            if existing is not None:
                timestamps = [ts for ts in existing if ts > cutoff]
                self._history.move_to_end(key)
            else:
                if len(self._history) >= effective_max_keys:
                    self._history.popitem(last=False)
                timestamps = []

            if max_requests <= 0 or (len(timestamps) + safe_cost) > max_requests:
                self._history[key] = timestamps
                retry_after = (
                    int(self.window_seconds - (now - timestamps[0])) + 1
                    if timestamps
                    else self.window_seconds
                )
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please slow down.",
                    headers={"Retry-After": str(max(1, retry_after))},
                )

            timestamps.extend([now] * safe_cost)
            self._history[key] = timestamps
            return max_requests - len(timestamps)

    def reset(self) -> None:
        with self._lock:
            self._history.clear()


rate_limiter = SimpleRateLimiter()


def get_client_ip(request: Request) -> str:
    """Extracts client IP safely without trusting spoofable X-Forwarded-For by default."""
    settings = get_settings()
    if settings.trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                idx = max(0, len(parts) - settings.trusted_proxy_hops)
                return parts[idx][:64]
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client is not None else None
    return str(host or "unknown")[:64]


async def check_api_rate_limit(
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> None:
    settings = get_settings()
    # Always key on authenticated user identity rather than raw spoofable headers
    caller_key = f"user:{user.user_id}"
    remaining = rate_limiter.check_rate_limit(
        key=caller_key,
        max_requests=settings.rate_limit_per_minute,
        max_keys=settings.rate_limit_max_keys,
    )
    request.state.rate_limit_remaining = remaining


async def check_public_rate_limit(request: Request) -> None:
    """IP-keyed rate limiter for unauthenticated public routes (never requires IAP)."""
    settings = get_settings()
    client_ip = get_client_ip(request)
    remaining = rate_limiter.check_rate_limit(
        key=f"pub:{client_ip}",
        max_requests=settings.public_rate_limit_per_minute,
        max_keys=settings.rate_limit_max_keys,
    )
    request.state.rate_limit_remaining = remaining


async def check_auth_rate_limit(request: Request) -> None:
    """Stricter IP-keyed rate limiter for login, signup, and password-reset OTP endpoints."""
    settings = get_settings()
    client_ip = get_client_ip(request)
    remaining = rate_limiter.check_rate_limit(
        key=f"auth:{client_ip}",
        max_requests=settings.auth_rate_limit_per_minute,
        max_keys=settings.rate_limit_max_keys,
    )
    request.state.rate_limit_remaining = remaining
