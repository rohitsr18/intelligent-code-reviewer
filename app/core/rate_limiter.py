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
            k for k, timestamps in self._history.items() if not timestamps or timestamps[-1] <= cutoff
        ]
        for k in stale_keys:
            self._history.pop(k, None)

    def check_rate_limit(self, key: str, max_requests: int) -> int:
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            if len(self._history) >= self.max_keys:
                self._evict_expired(cutoff)

            existing = self._history.get(key)
            if existing is not None:
                timestamps = [ts for ts in existing if ts > cutoff]
                self._history.move_to_end(key)
            else:
                if len(self._history) >= self.max_keys:
                    self._history.popitem(last=False)
                timestamps = []

            if len(timestamps) >= max_requests:
                self._history[key] = timestamps
                retry_after = int(self.window_seconds - (now - timestamps[0])) + 1
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please slow down.",
                    headers={"Retry-After": str(max(1, retry_after))},
                )

            timestamps.append(now)
            self._history[key] = timestamps
            return max_requests - len(timestamps)

    def reset(self) -> None:
        with self._lock:
            self._history.clear()


rate_limiter = SimpleRateLimiter()


async def check_api_rate_limit(
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> None:
    settings = get_settings()
    rate_limiter.max_keys = max(1, settings.rate_limit_max_keys)
    # Always key on authenticated user identity rather than raw spoofable headers
    caller_key = f"user:{user.user_id}"
    remaining = rate_limiter.check_rate_limit(
        key=caller_key,
        max_requests=settings.rate_limit_per_minute,
    )
    request.state.rate_limit_remaining = remaining
