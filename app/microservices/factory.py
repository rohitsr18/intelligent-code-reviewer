"""Shared FastAPI factory applying uniform security headers, 413 limiter, auth, and probes."""

import logging
import uuid
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.core.logging import setup_logging
from app.main import _REQUEST_ID_RE, MaxRequestBodyMiddleware, _build_security_headers
from app.microservices.client import ServiceRegistry
from app.microservices.config import get_microservices_settings

logger = logging.getLogger(__name__)


def create_service_app(
    service_name: str,
    *,
    title: str,
    routers: Optional[List[Tuple[APIRouter, str]]] = None,
    registry: Optional[ServiceRegistry] = None,
    readiness_hook: Optional[Callable[[], Dict[str, object]]] = None,
    enable_production_security_validation: bool = True,
) -> FastAPI:
    """Constructs a hardened, independently deployable FastAPI microservice."""
    app_settings = get_settings()
    setup_logging(level=app_settings.log_level, json_format=app_settings.is_production)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        if enable_production_security_validation:
            get_settings().validate_production_security()
            get_microservices_settings().validate_internal_security()
        try:
            yield
        finally:
            if registry is not None:
                await registry.aclose_all()

    service_app = FastAPI(
        title=title,
        version=app_settings.app_version,
        docs_url="/docs" if app_settings.is_local_env else None,
        redoc_url="/redoc" if app_settings.is_local_env else None,
        openapi_url="/openapi.json" if app_settings.is_local_env else None,
        lifespan=_lifespan,
    )
    service_app.state.service_name = service_name
    service_app.state.service_registry = registry
    service_app.add_middleware(MaxRequestBodyMiddleware)

    @service_app.middleware("http")
    async def _security_headers_mw(request: Request, call_next):
        incoming_req_id = request.headers.get("x-request-id", "")
        request_id = (
            incoming_req_id if _REQUEST_ID_RE.fullmatch(incoming_req_id) else str(uuid.uuid4())
        )
        request.state.request_id = request_id
        response = await call_next(request)
        for key, val in _build_security_headers(request_id).items():
            response.headers[key] = val
        response.headers["X-Service-Name"] = service_name
        return response

    @service_app.get("/health/live", tags=["health"])
    async def _health_live() -> Dict[str, str]:
        return {"status": "alive", "service": service_name}

    @service_app.get("/health/ready", tags=["health"])
    @service_app.get("/health", tags=["health"])
    async def _health_ready() -> Dict[str, object]:
        payload: Dict[str, object] = {
            "status": "ready",
            "service": service_name,
            "version": get_settings().app_version,
        }
        if registry is not None:
            payload["circuit_breakers"] = registry.health_snapshot()
        if readiness_hook is not None:
            extra = readiness_hook()
            if isinstance(extra, dict):
                payload.update(extra)
        return payload

    for router, prefix in routers or []:
        service_app.include_router(router, prefix=prefix)

    @service_app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        safe_errors = [
            {"type": e.get("type"), "loc": e.get("loc"), "msg": e.get("msg")} for e in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": safe_errors, "request_id": request_id, "service": service_name},
            headers=_build_security_headers(request_id),
        )

    @service_app.exception_handler(HTTPException)
    async def _http_handler(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        merged = dict(exc.headers) if exc.headers else {}
        merged.update(_build_security_headers(request_id))
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "request_id": request_id, "service": service_name},
            headers=merged,
        )

    @service_app.exception_handler(Exception)
    async def _global_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        logger.error(
            "Unhandled exception service=%s request_id=%s method=%s path=%s err=%s",
            service_name,
            request_id,
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "Internal Server Error",
                "message": "Something went wrong processing this request.",
                "service": service_name,
                "request_id": request_id,
            },
            headers=_build_security_headers(request_id),
        )

    return service_app
