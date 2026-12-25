import logging
import os
import re
import uuid
from contextlib import asynccontextmanager
from typing import AsyncGenerator
from fastapi import FastAPI, Request, status, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from starlette.staticfiles import StaticFiles
from app.core.config import get_settings
from app.core.logging import setup_logging
from app.api.v1.health import router as health_router
from app.api.v1.review import router as review_router
from app.api.v1.sessions import router as sessions_router
from app.api.v1.rules import router as rules_router
from app.api.v1.reviews_query import router as reviews_query_router
from app.api.v1.growth import router as growth_router
from app.api.v1.privacy import router as privacy_router

logger = logging.getLogger(__name__)
settings = get_settings()
setup_logging(level=settings.log_level, json_format=(settings.is_production))

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Temporary CSP until Branch 8 removes Tailwind Play CDN & inline scripts and locks down to pure 'self'.
_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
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
    yield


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


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    incoming_req_id = request.headers.get("x-request-id", "")
    request_id = incoming_req_id if _REQUEST_ID_RE.match(incoming_req_id) else str(uuid.uuid4())
    request.state.request_id = request_id

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = _CSP_POLICY
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

    if hasattr(request.state, "rate_limit_remaining"):
        response.headers["X-RateLimit-Remaining"] = str(request.state.rate_limit_remaining)

    return response


# Include Routers
app.include_router(health_router)
app.include_router(review_router, prefix="/api/v1")
app.include_router(sessions_router, prefix="/api/v1")
app.include_router(rules_router, prefix="/api/v1")
app.include_router(reviews_query_router, prefix="/api/v1")
app.include_router(growth_router, prefix="/api/v1")
app.include_router(privacy_router, prefix="/api/v1")

# Static assets and Web UI
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
INDEX_HTML = os.path.join(STATIC_DIR, "index.html")

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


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


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=exc.headers,
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "unknown")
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
    )
