import asyncio
import logging
import os
import re
import uuid
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.admin.background import monitor_loop
from app.admin.monitor import PerformanceTelemetryMiddleware
from app.api.v1.adapters import router as adapters_router
from app.api.v1.admin import router as admin_router
from app.api.v1.admin_auth import auth_router as admin_auth_router
from app.api.v1.autofix import router as autofix_router
from app.api.v1.enterprise_suite import router as enterprise_router
from app.api.v1.growth import router as growth_router
from app.api.v1.health import router as health_router
from app.api.v1.integrations import router as integrations_router
from app.api.v1.privacy import router as privacy_router
from app.api.v1.public_site import router as public_site_router
from app.api.v1.review import router as review_router
from app.api.v1.reviews_query import router as reviews_query_router
from app.api.v1.rules import router as rules_router
from app.api.v1.sessions import router as sessions_router
from app.auth.subscription_gate import require_active_subscription
from app.core.config import get_settings
from app.core.logging import setup_logging
from app.evals.nightly_scores import nightly_quality_eval_loop

logger = logging.getLogger(__name__)
settings = get_settings()
setup_logging(level=settings.log_level, json_format=(settings.is_production))

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Strict zero-CDN, zero-unsafe-inline Content Security Policy
_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    current_settings = get_settings()
    current_settings.validate_production_security()
    stop_event = asyncio.Event()
    monitor_task = None
    eval_task = None
    if current_settings.admin_monitor_enabled:
        monitor_task = asyncio.create_task(monitor_loop(stop_event))
    if (
        current_settings.quality_eval_enabled
        and current_settings.environment.strip().lower() != "test"
    ):
        eval_task = asyncio.create_task(nightly_quality_eval_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        for bg_task in (monitor_task, eval_task):
            if bg_task is not None:
                bg_task.cancel()
                try:
                    await bg_task
                except asyncio.CancelledError:
                    pass


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url="/docs" if settings.is_local_env else None,
    redoc_url="/redoc" if settings.is_local_env else None,
    openapi_url="/openapi.json" if settings.is_local_env else None,
    lifespan=lifespan,
)

# Never combine wildcard origins with allow_credentials=True
_cors_origins = [o.strip() for o in settings.allowed_cors_origins if o and o.strip()]
_has_wildcard = "*" in _cors_origins
_cors_headers = ["Authorization", "Content-Type", "X-Request-ID"]
if settings.is_local_env and settings.enable_mock_auth:
    _cors_headers.extend(["x-mock-user-email", "x-mock-user-role", "x-mock-user-id"])

if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if _has_wildcard else _cors_origins,
        allow_credentials=(not _has_wildcard),
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=_cors_headers,
    )


def _build_security_headers(request_id: str) -> dict:
    return {
        "X-Request-ID": request_id,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "X-XSS-Protection": "0",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": _CSP_POLICY,
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


class MaxRequestBodyMiddleware:
    """Pure ASGI body-size limiter executing BEFORE Starlette buffers JSON/multipart payloads."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = get_settings().max_request_body_bytes
        for key, value in scope.get("headers", []):
            if key.lower() == b"content-length":
                try:
                    content_length = int(value.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    content_length = -1
                if content_length > limit:
                    resp = JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "detail": f"Request body exceeds maximum allowed size of {limit} bytes."
                        },
                        headers=_build_security_headers(str(uuid.uuid4())),
                    )
                    await resp(scope, receive, send)
                    return

        received_bytes = 0
        too_large = False
        response_started = False

        async def _limited_receive() -> Message:
            nonlocal received_bytes, too_large
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > limit:
                    too_large = True
                    raise _PayloadTooLargeError(limit)
            return message

        async def _guarded_send(message: Message) -> None:
            nonlocal response_started
            if too_large and not response_started:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _limited_receive, _guarded_send)
        except _PayloadTooLargeError:
            pass

        if too_large and not response_started:
            resp = JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={"detail": f"Request body exceeds maximum allowed size of {limit} bytes."},
                headers=_build_security_headers(str(uuid.uuid4())),
            )
            await resp(scope, receive, send)


class _PayloadTooLargeError(Exception):
    def __init__(self, limit: int) -> None:
        self.limit = limit


app.add_middleware(MaxRequestBodyMiddleware)
app.add_middleware(PerformanceTelemetryMiddleware)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    incoming_req_id = request.headers.get("x-request-id", "")
    request_id = incoming_req_id if _REQUEST_ID_RE.fullmatch(incoming_req_id) else str(uuid.uuid4())
    request.state.request_id = request_id

    response = await call_next(request)
    for k, v in _build_security_headers(request_id).items():
        response.headers[k] = v

    if hasattr(request.state, "rate_limit_remaining"):
        response.headers["X-RateLimit-Remaining"] = str(request.state.rate_limit_remaining)

    return response


# Include Routers
_sub_gate = [Depends(require_active_subscription)]
app.include_router(health_router)
app.include_router(review_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(sessions_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(rules_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(reviews_query_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(growth_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(privacy_router, prefix="/api/v1")
app.include_router(integrations_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(autofix_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(adapters_router, prefix="/api/v1", dependencies=_sub_gate)
app.include_router(admin_auth_router, prefix="/api/v1")
app.include_router(admin_router, prefix="/api/v1")
app.include_router(public_site_router, prefix="/api/v1")
app.include_router(enterprise_router, prefix="/api/v1", dependencies=_sub_gate)

# Static assets and Web UI
# Static assets and Web UI (separate compiled React apps for public website and admin console)
_REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
WEBSITE_STATIC_DIR = os.path.join(_REPO_ROOT, "services", "public_site", "static")
ADMIN_STATIC_DIR = os.path.join(_REPO_ROOT, "services", "admin_portal", "static")
DESKTOP_STATIC_DIR = os.path.join(_REPO_ROOT, "services", "desktop_ui", "static")
INDEX_HTML = os.path.join(STATIC_DIR, "index.html")
ADMIN_HTML = os.path.join(ADMIN_STATIC_DIR, "index.html")
SITE_HTML = os.path.join(WEBSITE_STATIC_DIR, "index.html")
DESKTOP_HTML = os.path.join(DESKTOP_STATIC_DIR, "index.html")

if os.path.exists(WEBSITE_STATIC_DIR):
    app.mount("/static/website", StaticFiles(directory=WEBSITE_STATIC_DIR), name="website-static")
if os.path.exists(ADMIN_STATIC_DIR):
    app.mount("/static/admin-console", StaticFiles(directory=ADMIN_STATIC_DIR), name="admin-static")
if os.path.exists(DESKTOP_STATIC_DIR):
    app.mount("/static/desktop", StaticFiles(directory=DESKTOP_STATIC_DIR), name="desktop-static")
    desktop_assets = os.path.join(DESKTOP_STATIC_DIR, "assets")
    if os.path.exists(desktop_assets):
        app.mount("/desktop/assets", StaticFiles(directory=desktop_assets), name="desktop-assets")
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/desktop", include_in_schema=False)
@app.get("/desktop/", include_in_schema=False)
async def serve_desktop_studio():
    """Serves the compiled standalone CodeClap Studio React bundle for browser preview."""
    if os.path.exists(DESKTOP_HTML):
        return FileResponse(DESKTOP_HTML)
    return JSONResponse(status_code=404, content={"detail": "Desktop Studio bundle not built."})


@app.get("/", include_in_schema=False)
@app.get("/ui", include_in_schema=False)
async def serve_ui():
    """Serves the interactive web-based code reviewer dashboard."""
    if os.path.exists(INDEX_HTML):
        return FileResponse(INDEX_HTML, media_type="text/html")
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Web UI not found"},
    )


@app.get("/admin", include_in_schema=False)
async def serve_admin_ui():
    """Serves the Admin Operations Console HTML shell (data endpoints strictly require Role.ADMIN)."""
    if os.path.exists(ADMIN_HTML):
        return FileResponse(
            ADMIN_HTML,
            media_type="text/html",
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Admin console not found"},
    )


@app.get("/site", include_in_schema=False)
@app.get("/pricing", include_in_schema=False)
async def serve_public_site():
    """Serves the public product showcase & macOS/Windows pricing website."""
    if os.path.exists(SITE_HTML):
        return FileResponse(SITE_HTML, media_type="text/html")
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Website not found"},
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Strips raw echoed `input` values from 422 responses to prevent secret/PII reflection."""
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    safe_errors = []
    for err in exc.errors():
        safe_errors.append(
            {
                "type": err.get("type"),
                "loc": err.get("loc"),
                "msg": err.get("msg"),
            }
        )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": safe_errors, "request_id": request_id},
        headers=_build_security_headers(request_id),
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    merged_headers: dict = dict(exc.headers) if exc.headers else {}
    merged_headers.update(_build_security_headers(request_id))
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "request_id": request_id},
        headers=merged_headers,
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    logger.exception(
        "Unhandled server exception request_id=%s method=%s path=%s",
        request_id,
        request.method,
        request.url.path,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal Server Error",
            "message": "Something went wrong processing this request.",
            "request_id": request_id,
        },
        headers=_build_security_headers(request_id),
    )
