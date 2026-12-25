import logging
from typing import Any, Dict

from fastapi import APIRouter, Depends, status

from app.analytics.service import HistoricalLearningService, get_historical_learning_service
from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.rate_limiter import check_api_rate_limit
from app.reviewer.engine import get_review_cache
from app.storage.service import StorageService, get_storage_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/privacy", tags=["Privacy & GDPR"])


@router.get(
    "/export",
    summary="Export authenticated user's stored reviews, sessions, profile, and telemetry (GDPR Art. 15/20)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def export_my_data(
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
    learning: HistoricalLearningService = Depends(get_historical_learning_service),
) -> Dict[str, Any]:
    fs_data = await storage.export_user_data(user.user_id)
    bq_events = await learning.export_user_telemetry(user.user_id)
    logger.info("AUDIT privacy_export user_id=%s", user.user_id)
    return {
        **fs_data,
        "telemetry_events": bq_events,
    }


@router.delete(
    "/me",
    status_code=status.HTTP_200_OK,
    summary="Erase user data across Firestore, BigQuery telemetry, and in-memory cache (GDPR Art. 17)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def delete_my_data(
    user: AuthenticatedUser = Depends(get_current_user),
    storage: StorageService = Depends(get_storage_service),
    learning: HistoricalLearningService = Depends(get_historical_learning_service),
) -> Dict[str, Any]:
    fs_counts = await storage.delete_user_data(user.user_id)
    bq_status = await learning.delete_user_telemetry(user.user_id, user_email=user.email)
    get_review_cache().clear()
    logger.info(
        "AUDIT privacy_erasure user_id=%s firestore=%s bigquery=%s",
        user.user_id,
        fs_counts,
        bq_status,
    )
    return {
        "user_id": user.user_id,
        "status": "deleted",
        **fs_counts,
        "bigquery": bq_status,
    }
