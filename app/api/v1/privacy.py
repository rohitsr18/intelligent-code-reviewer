import logging
from typing import Any, Dict
from fastapi import APIRouter, Depends, status
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.rate_limiter import check_api_rate_limit
from app.storage.service import StorageService, get_storage_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/privacy", tags=["Privacy & GDPR"])


@router.get(
    "/export",
    summary="Export authenticated user's stored reviews, sessions, and growth profile (GDPR Art. 15/20)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def export_my_data(
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
) -> Dict[str, Any]:
    logger.info("AUDIT privacy_export user_id=%s", user.user_id)
    return await storage.export_user_data(user.user_id)


@router.delete(
    "/me",
    status_code=status.HTTP_200_OK,
    summary="Delete authenticated user's stored reviews, sessions, and growth profile (GDPR Art. 17)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def delete_my_data(
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
) -> Dict[str, Any]:
    counts = await storage.delete_user_data(user.user_id)
    logger.info("AUDIT privacy_erasure user_id=%s counts=%s", user.user_id, counts)
    return {
        "user_id": user.user_id,
        "status": "deleted",
        **counts,
    }
