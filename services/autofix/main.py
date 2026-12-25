"""AutoFix Microservice — isolated Agentic Multi-Step Auto-PR creation.

Reads reviews strictly through storage-privacy-service via ServiceClient (zero direct
Firestore credentials). Opt-in (`AUTO_PR_ENABLED=false` by default).
"""

from typing import Optional

from fastapi import FastAPI, HTTPException, status

from app.api.v1.autofix import router as autofix_router
from app.auth.iap import get_current_user
from app.microservices import (
    ServiceCallError,
    ServiceRegistry,
    create_service_app,
    require_internal_or_iap_user,
)
from app.storage.models import ReviewDocument
from app.storage.service import StorageService, get_storage_service


class _RemoteStorageAdapter:
    """Least-privilege read adapter fetching reviews from storage-privacy-service."""

    def __init__(self, registry: ServiceRegistry) -> None:
        self._registry = registry

    async def get_review(self, review_id: str) -> Optional[ReviewDocument]:
        client = self._registry.get("storage-privacy")
        if client is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="storage-privacy service is not configured",
            )
        try:
            resp = await client.get_json(f"/internal/v1/storage/reviews/{review_id}")
        except ServiceCallError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"storage-privacy service unavailable ({type(exc).__name__})",
            ) from exc
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to fetch review from storage-privacy service",
            )
        return ReviewDocument.model_validate(resp.json())


def create_app(
    *,
    registry: Optional[ServiceRegistry] = None,
    storage_service: Optional[StorageService] = None,
) -> FastAPI:
    reg = registry or ServiceRegistry()
    svc_app = create_service_app(
        "autofix",
        title="Code Sarathi — Agentic Auto-PR Microservice",
        routers=[(autofix_router, "/api/v1")],
        registry=reg,
    )
    svc_app.dependency_overrides[get_current_user] = require_internal_or_iap_user
    if storage_service is not None:
        svc_app.dependency_overrides[get_storage_service] = lambda: storage_service
    else:
        adapter = _RemoteStorageAdapter(reg)
        svc_app.dependency_overrides[get_storage_service] = lambda: adapter
    return svc_app


app = create_app()
