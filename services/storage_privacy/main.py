"""Storage & Privacy Microservice — sole owner of Cloud Firestore.

Owns reviews, sessions CRUD, feedback, growth profiles, and GDPR Art. 15/17/20 orchestration
(delegating BigQuery telemetry export/erasure to analytics-rules-service via ServiceClient).
"""

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, status
from pydantic import BaseModel

from app.api.v1.growth import router as growth_router
from app.api.v1.models import ReviewDetailResponse, validate_firestore_doc_id
from app.api.v1.review import get_review_submission
from app.api.v1.reviews_query import router as reviews_query_router
from app.api.v1.sessions import router as sessions_router
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.rate_limiter import check_api_rate_limit
from app.microservices import (
    REQUEST_ID_HEADER,
    ServiceCallError,
    ServiceRegistry,
    create_service_app,
    require_internal_or_iap_user,
    verify_internal_request,
)
from app.storage.models import ReviewDocument, ReviewSessionDocument
from app.storage.service import StorageService, get_storage_service

logger = logging.getLogger(__name__)


class AddRevisionRequest(BaseModel):
    review: ReviewDocument
    summary: str = ""


def _build_internal_router() -> APIRouter:
    router = APIRouter(
        prefix="/internal/v1/storage",
        tags=["storage-internal"],
        dependencies=[Depends(verify_internal_request)],
    )

    @router.post("/reviews", status_code=status.HTTP_201_CREATED)
    async def save_review_internal(
        doc: ReviewDocument,
        storage: StorageService = Depends(get_storage_service),
    ) -> Dict[str, Any]:
        ok = await storage.save_review(doc)
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to persist review document",
            )
        return {"saved": True, "review_id": doc.review_id}

    @router.get("/reviews/{review_id}")
    async def get_review_internal(
        review_id: str,
        storage: StorageService = Depends(get_storage_service),
    ) -> ReviewDocument:
        validate_firestore_doc_id(review_id, "review_id")
        doc = await storage.get_review(review_id)
        if doc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found")
        return doc

    @router.get("/sessions/{session_id}")
    async def get_session_internal(
        session_id: str,
        storage: StorageService = Depends(get_storage_service),
    ) -> ReviewSessionDocument:
        validate_firestore_doc_id(session_id, "session_id")
        sess = await storage.get_session(session_id)
        if sess is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
        return sess

    @router.post("/sessions/{session_id}/revisions")
    async def add_revision_internal(
        session_id: str,
        req: AddRevisionRequest,
        storage: StorageService = Depends(get_storage_service),
    ) -> ReviewSessionDocument:
        validate_firestore_doc_id(session_id, "session_id")
        try:
            updated = await storage.add_revision(session_id, req.review, req.summary)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
        return updated

    return router


def _build_review_read_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1/review", tags=["reviews-read"])
    router.add_api_route(
        "/{review_id}",
        get_review_submission,
        methods=["GET"],
        response_model=ReviewDetailResponse,
        dependencies=[Depends(check_api_rate_limit)],
    )
    return router


def _build_privacy_router(registry: ServiceRegistry) -> APIRouter:
    router = APIRouter(prefix="/api/v1/privacy", tags=["Privacy & GDPR"])

    @router.get("/export", dependencies=[Depends(check_api_rate_limit)])
    async def export_my_data(
        request: Request,
        user: AuthenticatedUser = Depends(get_current_user),
        storage: StorageService = Depends(get_storage_service),
    ) -> Dict[str, Any]:
        fs_data = await storage.export_user_data(user.user_id)
        analytics_client = registry.get("analytics-rules")
        telemetry_events: Any = []
        analytics_status = "ok"
        if analytics_client is not None:
            try:
                resp = await analytics_client.get_json(
                    "/internal/v1/analytics/export",
                    params={"user_id": user.user_id},
                    request_id=getattr(request.state, "request_id", None),
                )
                if resp.status_code == 200:
                    telemetry_events = resp.json().get("telemetry_events", [])
                else:
                    analytics_status = "degraded"
            except (ServiceCallError, Exception) as exc:
                logger.warning("Analytics export unavailable (%s)", type(exc).__name__)
                analytics_status = "unavailable"
        else:
            analytics_status = "unconfigured"

        logger.info("AUDIT privacy_export user_id=%s analytics=%s", user.user_id, analytics_status)
        return {
            **fs_data,
            "telemetry_events": telemetry_events,
            "telemetry_export_status": analytics_status,
        }

    @router.delete(
        "/me",
        status_code=status.HTTP_200_OK,
        dependencies=[Depends(check_api_rate_limit)],
    )
    async def delete_my_data(
        request: Request,
        response: Response,
        user: AuthenticatedUser = Depends(get_current_user),
        storage: StorageService = Depends(get_storage_service),
    ) -> Dict[str, Any]:
        fs_counts = await storage.delete_user_data(user.user_id)
        analytics_client = registry.get("analytics-rules")
        if analytics_client is None:
            bq_status: Dict[str, Any] = {
                "telemetry": {"status": "error", "detail": "analytics-rules unconfigured"},
                "rules": {"status": "error", "detail": "analytics-rules unconfigured"},
            }
        else:
            try:
                resp = await analytics_client.post_json(
                    "/internal/v1/analytics/erase",
                    {"user_id": user.user_id, "user_email": user.email},
                    request_id=getattr(request.state, "request_id", None),
                    headers={
                        REQUEST_ID_HEADER: getattr(request.state, "request_id", ""),
                    },
                )
                if resp.status_code == 200:
                    bq_status = resp.json()
                else:
                    bq_status = {
                        "telemetry": {"status": "error", "http_status": resp.status_code},
                        "rules": {"status": "error", "http_status": resp.status_code},
                    }
            except (ServiceCallError, Exception) as exc:
                logger.error("Analytics erasure call failed (%s)", type(exc).__name__)
                bq_status = {
                    "telemetry": {"status": "error", "error": type(exc).__name__},
                    "rules": {"status": "error", "error": type(exc).__name__},
                }

        bq_tel_status = str((bq_status.get("telemetry") or {}).get("status") or "")
        bq_rule_status = str((bq_status.get("rules") or {}).get("status") or "")
        all_statuses = {bq_tel_status, bq_rule_status}

        if "error" in all_statuses:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "user_id": user.user_id,
                    "status": "partial_failure",
                    **fs_counts,
                    "bigquery": bq_status,
                },
            )

        erasure_state = (
            "pending_erasure" if "pending_streaming_buffer" in all_statuses else "deleted"
        )
        if erasure_state == "pending_erasure":
            response.status_code = status.HTTP_202_ACCEPTED

        return {
            "user_id": user.user_id,
            "status": erasure_state,
            **fs_counts,
            "bigquery": bq_status,
        }

    return router


def create_app(
    *,
    registry: Optional[ServiceRegistry] = None,
    storage_service: Optional[StorageService] = None,
) -> FastAPI:
    reg = registry or ServiceRegistry()
    svc_app = create_service_app(
        "storage-privacy",
        title="Code Sarathi — Storage & Privacy Microservice",
        routers=[
            (_build_internal_router(), ""),
            (_build_review_read_router(), ""),
            (reviews_query_router, "/api/v1"),
            (growth_router, "/api/v1"),
            (sessions_router, "/api/v1"),
            (_build_privacy_router(reg), ""),
        ],
        registry=reg,
    )
    svc_app.dependency_overrides[get_current_user] = require_internal_or_iap_user
    if storage_service is not None:
        svc_app.dependency_overrides[get_storage_service] = lambda: storage_service
    return svc_app


app = create_app()
