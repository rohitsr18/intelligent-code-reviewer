from typing import Dict

from fastapi import APIRouter

from app.core.config import get_settings

router = APIRouter(tags=["Health"])


@router.get("/health")
@router.get("/health/live")
async def liveness() -> Dict[str, str]:
    return {"status": "alive"}


@router.get("/health/ready")
async def readiness() -> Dict[str, str]:
    # Avoid disclosing environment, auth mode, or security feature flags publicly.
    settings = get_settings()
    return {
        "status": "ready",
        "version": settings.app_version,
    }
