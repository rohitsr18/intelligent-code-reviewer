"""Public Website Microservice — isolated React SPA (`apps/website`) and checkout BFF.

Owns zero admin code, zero admin secrets, zero database credentials, and zero LLM credentials.
Proxies catalog, quote, and subscribe calls strictly via circuit-broken client to `billing-tax`.
"""

import os
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response, status
from fastapi.responses import FileResponse, JSONResponse
from starlette.staticfiles import StaticFiles

from app.api.v1.public_site import PublicQuoteRequest, PublicSubscribeRequest
from app.core.rate_limiter import check_api_rate_limit
from app.microservices import (
    CircuitOpenError,
    ServiceCallError,
    ServiceRegistry,
    ServiceTimeoutError,
    create_service_app,
)

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
_INDEX_HTML = os.path.join(_STATIC_DIR, "index.html")


def _require_client(reg: ServiceRegistry, name: str):
    client = reg.get(name)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Downstream service '{name}' is not configured.",
        )
    return client


def create_app(*, registry: Optional[ServiceRegistry] = None) -> FastAPI:
    reg = registry or ServiceRegistry()
    site_app = create_service_app(
        "public-site",
        title="Code Sarathi — Public Website & Pricing Microservice",
        registry=reg,
    )

    if os.path.exists(_STATIC_DIR):
        site_app.mount("/static/website", StaticFiles(directory=_STATIC_DIR), name="website-static")

    @site_app.get("/", include_in_schema=False)
    @site_app.get("/site", include_in_schema=False)
    @site_app.get("/pricing", include_in_schema=False)
    async def serve_website():
        if os.path.exists(_INDEX_HTML):
            return FileResponse(_INDEX_HTML, media_type="text/html")
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Website bundle not found"},
        )

    @site_app.get("/api/v1/public/catalog", dependencies=[Depends(check_api_rate_limit)])
    async def public_catalog(
        response: Response,
        country: str = Query(default="US", min_length=2, max_length=2),
    ) -> Dict[str, Any]:
        client = _require_client(reg, "billing-tax")
        try:
            upstream = await client.get_json("/internal/v1/catalog", params={"country": country})
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "public, max-age=60"
        return upstream.json()

    @site_app.post("/api/v1/public/quote", dependencies=[Depends(check_api_rate_limit)])
    async def public_quote(req: PublicQuoteRequest, response: Response) -> Dict[str, Any]:
        client = _require_client(reg, "billing-tax")
        try:
            upstream = await client.post_json("/internal/v1/quote", req.model_dump(mode="json"))
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code != 200:
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.headers["Cache-Control"] = "no-store"
        return upstream.json()

    @site_app.post(
        "/api/v1/public/subscribe",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(check_api_rate_limit)],
    )
    async def public_subscribe(
        req: PublicSubscribeRequest,
        response: Response,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    ) -> Dict[str, Any]:
        billing = _require_client(reg, "billing-tax")
        fwd_headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        try:
            upstream = await billing.post_json(
                "/internal/v1/subscribe",
                req.model_dump(mode="json"),
                headers=fwd_headers,
            )
        except (CircuitOpenError, ServiceTimeoutError, ServiceCallError) as exc:
            raise HTTPException(
                status_code=getattr(exc, "status_code", 503), detail=str(exc)
            ) from exc
        if upstream.status_code not in (200, 201):
            raise HTTPException(status_code=upstream.status_code, detail=upstream.text)
        response.status_code = upstream.status_code
        response.headers["Cache-Control"] = "no-store"

        # Best-effort alert evaluation; never fail checkout if monitoring-alerts is down
        mon = reg.get("monitoring-alerts")
        if mon is not None:
            try:
                await mon.post_json("/internal/v1/alerts/evaluate", {"window_seconds": 300})
            except Exception:
                pass
        return upstream.json()

    return site_app


app = create_app()
