"""API Gateway & Web BFF Microservice — single public entry point for Code Sarathi.

Owns static Web UI, IAP JWT auth verification, CORS, CSP/security headers, request-size limits,
rate limiting, aggregated health checks, and circuit-broken proxying to all 8 internal services.
Holds zero database, BigQuery, LLM, or SCM webhook credentials.
"""

import asyncio
import logging
import os
import re
from typing import Dict, Optional, Tuple

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.staticfiles import StaticFiles

from app.admin.geo import (
    INTERNAL_GEO_COUNTRY_HEADER,
    INTERNAL_GEO_SOURCE_HEADER,
    TRUSTED_EDGE_GEO_HEADERS,
)
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit
from app.microservices import (
    ACTOR_EMAIL_HEADER,
    ACTOR_HD_HEADER,
    ACTOR_ROLE_HEADER,
    ACTOR_USER_ID_HEADER,
    INTERNAL_TOKEN_HEADER,
    CircuitOpenError,
    ServiceCallError,
    ServiceRegistry,
    ServiceTimeoutError,
    create_service_app,
)

logger = logging.getLogger(__name__)

_REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
_STATIC_DIR = os.path.join(_REPO_ROOT, "app", "static")
_WEBSITE_STATIC_DIR = os.path.join(_REPO_ROOT, "services", "public_site", "static")
_ADMIN_STATIC_DIR = os.path.join(_REPO_ROOT, "services", "admin_portal", "static")
_INDEX_HTML = os.path.join(_STATIC_DIR, "index.html")
_ADMIN_HTML = os.path.join(_ADMIN_STATIC_DIR, "index.html")
_SITE_HTML = os.path.join(_WEBSITE_STATIC_DIR, "index.html")

_STATIC_ANALYSIS_PATHS = frozenset(
    {
        "/api/v1/review/detect-language",
        "/api/v1/review/audit-dependencies",
        "/api/v1/review/scan-sast",
        "/api/v1/review/audit-tests",
        "/api/v1/review/sweep-artifacts",
        "/api/v1/review/detect-contract-drift",
        "/api/v1/review/lint-architecture",
        "/api/v1/review/detect-slop",
        "/api/v1/review/blast-radius",
        "/api/v1/review/scan-mcp",
        "/api/v1/review/compress-packet",
    }
)
_ORCHESTRATOR_EXACT_PATHS = frozenset(
    {
        "/api/v1/review/submit",
        "/api/v1/review/models",
        "/api/v1/review/auto-resolve",
        "/api/v1/review/plan-info",
    }
)
_SESSION_REVISE_RE = re.compile(r"^/api/v1/sessions/[^/]+/revise\Z")
_WEBHOOK_PATH_PREFIX = "/api/v1/integrations/webhooks/"

_PASSTHROUGH_REQ_HEADERS = (
    "content-type",
    "accept",
    "x-github-event",
    "x-github-delivery",
    "x-hub-signature-256",
    "x-gitlab-event",
    "x-gitlab-event-uuid",
    "x-gitlab-token",
    "stripe-signature",
    "idempotency-key",
    "cookie",
    "authorization",
    "x-admin-csrf",
    "x-user-csrf",
)
_PASSTHROUGH_RESP_HEADERS = (
    "content-type",
    "x-review-persisted",
    "x-degraded-services",
    "x-service-name",
    "retry-after",
    "cache-control",
    "pragma",
    "set-cookie",
    "content-disposition",
    "x-content-sha256",
    "vary",
)
_FORBIDDEN_INCOMING_HEADERS = frozenset(
    {
        ACTOR_USER_ID_HEADER.lower(),
        ACTOR_EMAIL_HEADER.lower(),
        ACTOR_ROLE_HEADER.lower(),
        ACTOR_HD_HEADER.lower(),
        INTERNAL_TOKEN_HEADER.lower(),
        INTERNAL_GEO_COUNTRY_HEADER.lower(),
        INTERNAL_GEO_SOURCE_HEADER.lower(),
    }
)


def resolve_target_service(path: str, method: str) -> Optional[Tuple[str, bool]]:
    """Returns (target_service_name, requires_iap_auth) for an incoming /api/v1/* path."""
    if path.startswith(_WEBHOOK_PATH_PREFIX):
        return ("integrations", False)
    if path == "/api/v1/admin/webhooks/stripe":
        return ("billing-tax", False)
    if path.startswith("/api/v1/admin/auth/"):
        return ("admin-portal", False)
    if path.startswith("/api/v1/public/"):
        return ("public-site", False)
    if path == "/api/v1/admin" or path.startswith("/api/v1/admin/"):
        return ("admin-portal", False)
    if path in _STATIC_ANALYSIS_PATHS:
        return ("static-analysis", True)
    if path in _ORCHESTRATOR_EXACT_PATHS or _SESSION_REVISE_RE.fullmatch(path):
        return ("review-orchestrator", True)
    if path.startswith("/api/v1/review/"):
        return ("storage-privacy", True)
    if path in ("/api/v1/reviews", "/api/v1/sessions") or path.startswith(
        ("/api/v1/reviews/", "/api/v1/sessions/", "/api/v1/growth/", "/api/v1/privacy/")
    ):
        return ("storage-privacy", True)
    if path == "/api/v1/rules" or path.startswith("/api/v1/rules/"):
        return ("analytics-rules", True)
    if path.startswith("/api/v1/integrations/"):
        return ("integrations", True)
    if path.startswith("/api/v1/autofix/"):
        return ("autofix", True)
    if path == "/api/v1/adapters" or path.startswith("/api/v1/adapters/"):
        return ("tuning-adapters", True)
    return None


def _extract_safe_forward_headers(request: Request) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for key in _PASSTHROUGH_REQ_HEADERS:
        if key in _FORBIDDEN_INCOMING_HEADERS:
            continue
        val = request.headers.get(key)
        if val is not None:
            out[key] = val
    if get_settings().trust_geo_headers:
        for geo_hdr in TRUSTED_EDGE_GEO_HEADERS:
            val = request.headers.get(geo_hdr)
            if val is not None:
                out[geo_hdr] = val
    return out


async def _probe_downstream_health(registry: ServiceRegistry) -> Dict[str, str]:
    service_names = (
        "security-dlp",
        "static-analysis",
        "review-orchestrator",
        "storage-privacy",
        "analytics-rules",
        "integrations",
        "autofix",
        "tuning-adapters",
        "billing-tax",
        "monitoring-alerts",
        "public-site",
        "admin-portal",
    )

    async def _probe_one(name: str) -> Tuple[str, str]:
        client = registry.get(name)
        if client is None:
            return (name, "unconfigured")
        try:
            resp = await asyncio.wait_for(client.get_json("/health/live"), timeout=2.0)
            return (name, "alive" if resp.status_code == 200 else f"http_{resp.status_code}")
        except Exception:
            return (name, "unavailable")

    results = await asyncio.gather(*(_probe_one(name) for name in service_names))
    return dict(results)


def create_app(*, registry: Optional[ServiceRegistry] = None) -> FastAPI:
    reg = registry or ServiceRegistry()
    gateway_app = create_service_app(
        "gateway",
        title="Code Sarathi — API Gateway & Web BFF",
        registry=reg,
    )

    # Apply strict CORS policy at the single public boundary
    settings = get_settings()
    cors_origins = [o.strip() for o in settings.allowed_cors_origins if o and o.strip()]
    if cors_origins:
        has_wildcard = "*" in cors_origins
        cors_headers = ["Authorization", "Content-Type", "X-Request-ID"]
        if settings.is_local_env and settings.enable_mock_auth:
            cors_headers.extend(["x-mock-user-email", "x-mock-user-role", "x-mock-user-id"])
        gateway_app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"] if has_wildcard else cors_origins,
            allow_credentials=(not has_wildcard),
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=cors_headers,
        )

    if os.path.exists(_WEBSITE_STATIC_DIR):
        gateway_app.mount(
            "/static/website", StaticFiles(directory=_WEBSITE_STATIC_DIR), name="website-static"
        )
    if os.path.exists(_ADMIN_STATIC_DIR):
        gateway_app.mount(
            "/static/admin-console", StaticFiles(directory=_ADMIN_STATIC_DIR), name="admin-static"
        )
    if os.path.exists(_STATIC_DIR):
        gateway_app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    @gateway_app.get("/", include_in_schema=False)
    @gateway_app.get("/ui", include_in_schema=False)
    async def serve_ui():
        if os.path.exists(_INDEX_HTML):
            return FileResponse(_INDEX_HTML, media_type="text/html")
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Web UI not found"},
        )

    @gateway_app.get("/admin", include_in_schema=False)
    async def serve_admin_ui():
        if os.path.exists(_ADMIN_HTML):
            return FileResponse(
                _ADMIN_HTML,
                media_type="text/html",
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Admin console not found"},
        )

    @gateway_app.get("/site", include_in_schema=False)
    @gateway_app.get("/pricing", include_in_schema=False)
    async def serve_public_site():
        if os.path.exists(_SITE_HTML):
            return FileResponse(_SITE_HTML, media_type="text/html")
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Website not found"},
        )

    @gateway_app.get(
        "/api/v1/sessions/me",
        tags=["gateway-auth"],
        dependencies=[Depends(check_api_rate_limit)],
    )
    async def get_current_session_me(
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> Dict[str, object]:
        return {
            "user_id": user.user_id,
            "email": user.email,
            "role": user.role.value,
            "hosted_domain": user.hosted_domain,
        }

    @gateway_app.get("/api/v1/gateway/services-health", tags=["health"])
    async def gateway_services_health() -> Dict[str, object]:
        statuses = await _probe_downstream_health(reg)
        degraded = [name for name, st in statuses.items() if st == "unavailable"]
        return {
            "status": "degraded" if degraded else "ready",
            "service": "gateway",
            "services": statuses,
            "circuit_breakers": reg.health_snapshot(),
        }

    @gateway_app.api_route(
        "/api/v1/{full_path:path}",
        methods=["GET", "POST", "PUT", "DELETE"],
        include_in_schema=False,
        dependencies=[Depends(check_api_rate_limit)],
    )
    async def proxy_api(request: Request, full_path: str) -> Response:
        path = f"/api/v1/{full_path}"
        route_info = resolve_target_service(path, request.method)
        if route_info is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown API route: {path}",
            )
        target_name, requires_auth = route_info
        actor: Optional[AuthenticatedUser] = None
        if requires_auth:
            actor = await get_current_user(request)
        elif path == "/api/v1/admin" or (
            path.startswith("/api/v1/admin/")
            and not path.startswith("/api/v1/admin/auth/")
            and path != "/api/v1/admin/webhooks/stripe"
        ):
            # Support dual auth: session cookie/bearer handled by admin-portal, or verified IAP/mock
            has_session_cred = bool(
                request.cookies.get("cs_admin_session")
                or request.headers.get("authorization", "").lower().startswith("bearer ")
            )
            if not has_session_cred:
                actor = await get_current_user(request)

        client = reg.get(target_name)
        if client is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Downstream service '{target_name}' is not configured.",
            )

        body = await request.body()
        params: Dict[str, object] = dict(request.query_params)
        req_id = getattr(request.state, "request_id", None)
        fwd_headers = _extract_safe_forward_headers(request)

        try:
            upstream = await client.request(
                request.method,
                path,
                content=body if body else None,
                params=params if params else None,
                headers=fwd_headers,
                actor=actor,
                request_id=req_id,
            )
        except CircuitOpenError as exc:
            retry_after = str(max(1, int(exc.retry_after_seconds)))
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "detail": f"Service '{target_name}' temporarily unavailable (circuit open).",
                    "service": target_name,
                    "request_id": req_id,
                },
                headers={"Retry-After": retry_after},
            )
        except ServiceTimeoutError as exc:
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail=str(exc),
            ) from exc
        except ServiceCallError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc

        resp_headers: Dict[str, str] = {}
        for h_name in _PASSTHROUGH_RESP_HEADERS:
            h_val = upstream.headers.get(h_name)
            if h_val is not None:
                resp_headers[h_name] = h_val

        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=resp_headers,
        )

    return gateway_app


def _make_default_app() -> FastAPI:
    return create_app()


app = _make_default_app()
