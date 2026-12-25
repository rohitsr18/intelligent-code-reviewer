"""Thread-safe circuit breaker (Closed -> Open -> Half-Open) for inter-service fault isolation."""

import threading
import time
from enum import Enum
from typing import Any, Callable, Dict


class BreakerState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(RuntimeError):
    """Raised immediately when calls are short-circuited to protect a degraded downstream."""

    def __init__(self, service_name: str, retry_after_seconds: float) -> None:
        self.service_name = service_name
        self.retry_after_seconds = max(0.0, retry_after_seconds)
        super().__init__(
            f"Circuit breaker open for '{service_name}'; retry after {self.retry_after_seconds:.1f}s."
        )


class CircuitBreaker:
    """Per-downstream circuit breaker preventing cascading hangs and retry storms."""

    def __init__(
        self,
        service_name: str,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        half_open_max_calls: int = 2,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.service_name = service_name
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_seconds = max(0.1, recovery_timeout_seconds)
        self.half_open_max_calls = max(1, half_open_max_calls)
        self._clock = clock
        self._lock = threading.Lock()
        self._state = BreakerState.CLOSED
        self._consecutive_failures = 0
        self._opened_at = 0.0
        self._half_open_in_flight = 0
        self._half_open_successes = 0
        self._total_short_circuits = 0

    @property
    def state(self) -> BreakerState:
        with self._lock:
            self._maybe_transition_to_half_open()
            return self._state

    def _maybe_transition_to_half_open(self) -> None:
        if self._state == BreakerState.OPEN:
            if (self._clock() - self._opened_at) >= self.recovery_timeout_seconds:
                self._state = BreakerState.HALF_OPEN
                self._half_open_in_flight = 0
                self._half_open_successes = 0

    def allow_request(self) -> bool:
        with self._lock:
            self._maybe_transition_to_half_open()
            if self._state == BreakerState.CLOSED:
                return True
            if self._state == BreakerState.OPEN:
                self._total_short_circuits += 1
                return False
            # HALF_OPEN: admit bounded probe traffic only
            if self._half_open_in_flight < self.half_open_max_calls:
                self._half_open_in_flight += 1
                return True
            self._total_short_circuits += 1
            return False

    def retry_after_seconds(self) -> float:
        with self._lock:
            if self._state != BreakerState.OPEN:
                return 0.0
            remaining = self.recovery_timeout_seconds - (self._clock() - self._opened_at)
            return max(0.0, remaining)

    def record_success(self) -> None:
        with self._lock:
            if self._state == BreakerState.HALF_OPEN:
                self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
                self._half_open_successes += 1
                if self._half_open_successes >= self.half_open_max_calls:
                    self._state = BreakerState.CLOSED
                    self._consecutive_failures = 0
                    self._half_open_successes = 0
            else:
                self._consecutive_failures = 0

    def record_failure(self) -> None:
        with self._lock:
            if self._state == BreakerState.HALF_OPEN:
                self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
                self._state = BreakerState.OPEN
                self._opened_at = self._clock()
                self._half_open_successes = 0
                return
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold:
                self._state = BreakerState.OPEN
                self._opened_at = self._clock()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self._maybe_transition_to_half_open()
            return {
                "service": self.service_name,
                "state": self._state.value,
                "consecutive_failures": self._consecutive_failures,
                "short_circuits": self._total_short_circuits,
            }


class CircuitBreakerRegistry:
    """Thread-safe container of per-service CircuitBreaker instances."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        half_open_max_calls: int = 2,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._half_open_max_calls = half_open_max_calls
        self._lock = threading.Lock()
        self._breakers: Dict[str, CircuitBreaker] = {}

    def get(self, service_name: str) -> CircuitBreaker:
        with self._lock:
            breaker = self._breakers.get(service_name)
            if breaker is None:
                breaker = CircuitBreaker(
                    service_name,
                    failure_threshold=self._failure_threshold,
                    recovery_timeout_seconds=self._recovery_timeout_seconds,
                    half_open_max_calls=self._half_open_max_calls,
                )
                self._breakers[service_name] = breaker
            return breaker

    def snapshots(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            items = list(self._breakers.items())
        return {name: br.snapshot() for name, br in items}
