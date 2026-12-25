"""Shared microservices foundation: config, circuit breakers, bulkheads, auth, client, and factory."""

from app.microservices.auth import (
    ACTOR_EMAIL_HEADER,
    ACTOR_HD_HEADER,
    ACTOR_ROLE_HEADER,
    ACTOR_USER_ID_HEADER,
    INTERNAL_TOKEN_HEADER,
    REQUEST_ID_HEADER,
    actor_from_headers,
    build_internal_auth_headers,
    headers_from_actor,
    require_internal_or_iap_user,
    verify_internal_request,
)
from app.microservices.circuit_breaker import (
    BreakerState,
    CircuitBreaker,
    CircuitBreakerRegistry,
    CircuitOpenError,
)
from app.microservices.client import (
    ServiceBusyError,
    ServiceCallError,
    ServiceClient,
    ServiceRegistry,
    ServiceTimeoutError,
    ServiceUnavailableError,
)
from app.microservices.config import (
    ALL_SERVICE_NAMES,
    MicroservicesSettings,
    get_microservices_settings,
)
from app.microservices.factory import create_service_app

__all__ = [
    "ACTOR_EMAIL_HEADER",
    "ACTOR_HD_HEADER",
    "ACTOR_ROLE_HEADER",
    "ACTOR_USER_ID_HEADER",
    "ALL_SERVICE_NAMES",
    "INTERNAL_TOKEN_HEADER",
    "REQUEST_ID_HEADER",
    "BreakerState",
    "CircuitBreaker",
    "CircuitBreakerRegistry",
    "CircuitOpenError",
    "MicroservicesSettings",
    "ServiceBusyError",
    "ServiceCallError",
    "ServiceClient",
    "ServiceRegistry",
    "ServiceTimeoutError",
    "ServiceUnavailableError",
    "actor_from_headers",
    "build_internal_auth_headers",
    "create_service_app",
    "get_microservices_settings",
    "headers_from_actor",
    "require_internal_or_iap_user",
    "verify_internal_request",
]
