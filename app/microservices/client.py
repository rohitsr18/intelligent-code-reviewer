"""Resilient async inter-service HTTP client with circuit breakers, bulkheads, and retries."""

import asyncio
import logging
import random
from typing import Any, Dict, Optional

import httpx

from app.auth.models import AuthenticatedUser
from app.microservices.auth import (
    REQUEST_ID_HEADER,
    build_internal_auth_headers,
    headers_from_actor,
)
from app.microservices.circuit_breaker import (
    CircuitBreaker,
    CircuitBreakerRegistry,
    CircuitOpenError,
)
from app.microservices.config import MicroservicesSettings, get_microservices_settings

logger = logging.getLogger(__name__)

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD"})
_TRANSIENT_STATUS_CODES = frozenset({502, 503, 504})


class ServiceCallError(RuntimeError):
    """Base exception for inter-service failures."""

    def __init__(self, service_name: str, message: str, status_code: int = 503) -> None:
        self.service_name = service_name
        self.status_code = status_code
        super().__init__(message)


class ServiceUnavailableError(ServiceCallError):
    """Raised when a downstream service is unreachable or returns 5xx."""


class ServiceTimeoutError(ServiceCallError):
    """Raised when a downstream service exceeds its configured timeout."""

    def __init__(self, service_name: str, message: str) -> None:
        super().__init__(service_name, message, status_code=504)


class ServiceBusyError(ServiceCallError):
    """Raised when the per-service bulkhead concurrency limit is saturated."""

    def __init__(self, service_name: str, message: str) -> None:
        super().__init__(service_name, message, status_code=503)


class ServiceClient:
    """Pooled async HTTP client enforcing isolation guarantees against a single downstream."""

    def __init__(
        self,
        target_service: str,
        base_url: str,
        *,
        timeout_seconds: Optional[float] = None,
        max_concurrent: Optional[int] = None,
        bulkhead_wait_timeout_seconds: Optional[float] = None,
        max_retries_get: Optional[int] = None,
        circuit_breaker: Optional[CircuitBreaker] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        settings: Optional[MicroservicesSettings] = None,
    ) -> None:
        self.target_service = target_service
        self.base_url = base_url.rstrip("/")
        self._settings = settings or get_microservices_settings()
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.timeout_for(target_service)
        )
        self.max_concurrent = (
            max_concurrent
            if max_concurrent is not None
            else self._settings.bulkhead_default_max_concurrent
        )
        self.bulkhead_wait_timeout_seconds = (
            bulkhead_wait_timeout_seconds
            if bulkhead_wait_timeout_seconds is not None
            else self._settings.bulkhead_wait_timeout_seconds
        )
        self.max_retries_get = (
            max_retries_get if max_retries_get is not None else self._settings.max_retries_get
        )
        self.circuit_breaker = circuit_breaker or CircuitBreaker(
            target_service,
            failure_threshold=self._settings.cb_failure_threshold,
            recovery_timeout_seconds=self._settings.cb_recovery_timeout_seconds,
            half_open_max_calls=self._settings.cb_half_open_max_calls,
        )
        self._transport = transport
        self._semaphore = asyncio.Semaphore(max(1, self.max_concurrent))
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=httpx.Timeout(self.timeout_seconds),
                transport=self._transport,
                follow_redirects=False,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        content: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        actor: Optional[AuthenticatedUser] = None,
        request_id: Optional[str] = None,
    ) -> httpx.Response:
        if not self.base_url:
            raise ServiceUnavailableError(
                self.target_service,
                f"Service '{self.target_service}' URL is not configured.",
            )

        if not self.circuit_breaker.allow_request():
            raise CircuitOpenError(
                self.target_service,
                self.circuit_breaker.retry_after_seconds(),
            )

        try:
            await asyncio.wait_for(
                self._semaphore.acquire(),
                timeout=min(self.timeout_seconds, self.bulkhead_wait_timeout_seconds),
            )
        except asyncio.TimeoutError as exc:
            # Release half-open probe accounting cleanly without tripping downstream health if merely saturated
            if self.circuit_breaker.state.value == "half_open":
                self.circuit_breaker.record_failure()
            raise ServiceBusyError(
                self.target_service,
                f"Service '{self.target_service}' bulkhead saturated (max={self.max_concurrent}).",
            ) from exc

        try:
            return await self._execute_with_retry(
                method.upper(),
                path,
                json_body=json_body,
                content=content,
                params=params,
                headers=headers,
                actor=actor,
                request_id=request_id,
            )
        finally:
            self._semaphore.release()

    async def _execute_with_retry(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        content: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        actor: Optional[AuthenticatedUser] = None,
        request_id: Optional[str] = None,
    ) -> httpx.Response:
        merged_headers: Dict[str, str] = {}
        if headers:
            merged_headers.update(headers)
        if actor is not None:
            merged_headers.update(headers_from_actor(actor))
        if request_id:
            merged_headers[REQUEST_ID_HEADER] = request_id
        merged_headers.update(build_internal_auth_headers(self.base_url, settings=self._settings))

        max_attempts = (1 + self.max_retries_get) if method in _IDEMPOTENT_METHODS else 1
        client = self._get_client()

        last_exc: Optional[Exception] = None
        for attempt in range(max_attempts):
            try:
                resp = await asyncio.wait_for(
                    client.request(
                        method,
                        path,
                        json=json_body,
                        content=content,
                        params=params,
                        headers=merged_headers,
                    ),
                    timeout=self.timeout_seconds,
                )
            except (httpx.TimeoutException, asyncio.TimeoutError) as exc:
                last_exc = exc
                if attempt + 1 < max_attempts:
                    await asyncio.sleep(0.05 * (2**attempt) + random.uniform(0.0, 0.05))
                    continue
                self.circuit_breaker.record_failure()
                logger.warning(
                    "Service call timed out target=%s method=%s path=%s",
                    self.target_service,
                    method,
                    path,
                )
                raise ServiceTimeoutError(
                    self.target_service,
                    f"Service '{self.target_service}' timed out after {self.timeout_seconds}s.",
                ) from exc
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt + 1 < max_attempts:
                    await asyncio.sleep(0.05 * (2**attempt) + random.uniform(0.0, 0.05))
                    continue
                self.circuit_breaker.record_failure()
                logger.warning(
                    "Service call transport failure target=%s error=%s",
                    self.target_service,
                    type(exc).__name__,
                )
                raise ServiceUnavailableError(
                    self.target_service,
                    f"Service '{self.target_service}' unreachable ({type(exc).__name__}).",
                ) from exc

            # Only 5xx responses indicate downstream health failure; 4xx never trips circuit breaker.
            if resp.status_code >= 500:
                if resp.status_code in _TRANSIENT_STATUS_CODES and attempt + 1 < max_attempts:
                    await asyncio.sleep(0.05 * (2**attempt) + random.uniform(0.0, 0.05))
                    continue
                self.circuit_breaker.record_failure()
                return resp

            self.circuit_breaker.record_success()
            return resp

        self.circuit_breaker.record_failure()
        raise ServiceUnavailableError(
            self.target_service,
            f"Service '{self.target_service}' failed ({type(last_exc).__name__ if last_exc else 'unknown'}).",
        )

    async def post_json(
        self,
        path: str,
        payload: Dict[str, Any],
        *,
        actor: Optional[AuthenticatedUser] = None,
        request_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        return await self.request(
            "POST",
            path,
            json_body=payload,
            actor=actor,
            request_id=request_id,
            headers=headers,
        )

    async def get_json(
        self,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        actor: Optional[AuthenticatedUser] = None,
        request_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        return await self.request(
            "GET",
            path,
            params=params,
            actor=actor,
            request_id=request_id,
            headers=headers,
        )

    async def delete_json(
        self,
        path: str,
        *,
        actor: Optional[AuthenticatedUser] = None,
        request_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        return await self.request(
            "DELETE",
            path,
            actor=actor,
            request_id=request_id,
            headers=headers,
        )


class ServiceRegistry:
    """Registry holding one isolated ServiceClient per downstream bounded context."""

    def __init__(self, settings: Optional[MicroservicesSettings] = None) -> None:
        self._settings = settings or get_microservices_settings()
        self._breakers = CircuitBreakerRegistry(
            failure_threshold=self._settings.cb_failure_threshold,
            recovery_timeout_seconds=self._settings.cb_recovery_timeout_seconds,
            half_open_max_calls=self._settings.cb_half_open_max_calls,
        )
        self._clients: Dict[str, ServiceClient] = {}

    def register(self, client: ServiceClient) -> None:
        self._clients[client.target_service] = client

    def get(self, target_service: str) -> Optional[ServiceClient]:
        existing = self._clients.get(target_service)
        if existing is not None:
            return existing
        url = self._settings.service_url_map().get(target_service, "")
        if not url:
            return None
        client = ServiceClient(
            target_service,
            url,
            circuit_breaker=self._breakers.get(target_service),
            settings=self._settings,
        )
        self._clients[target_service] = client
        return client

    def health_snapshot(self) -> Dict[str, Dict[str, Any]]:
        out = {}
        for name, client in self._clients.items():
            out[name] = client.circuit_breaker.snapshot()
        return out

    async def aclose_all(self) -> None:
        for client in list(self._clients.values()):
            await client.aclose()
