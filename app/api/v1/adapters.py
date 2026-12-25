"""FastAPI endpoints for Vertex AI Model Garden Fine-Tuned Enterprise Adapters."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser, Role
from app.auth.rbac import require_role
from app.core.rate_limiter import check_api_rate_limit
from app.tuning.models import (
    AdapterEvalMetrics,
    DatasetBuildRequest,
    DatasetBuildResult,
    EnterpriseAdapterRecord,
    TuningJobRequest,
    TuningJobResponse,
)
from app.tuning.service import EnterpriseAdapterService, get_enterprise_adapter_service

router = APIRouter(prefix="/adapters", tags=["Vertex AI Enterprise Adapters"])


@router.get(
    "",
    response_model=List[EnterpriseAdapterRecord],
    summary="List enterprise tuned adapters (masks dataset URI/creator for non-admins)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def list_adapters(
    language: Optional[str] = Query(default=None, max_length=32),
    user: AuthenticatedUser = Depends(get_current_user),
    service: EnterpriseAdapterService = Depends(get_enterprise_adapter_service),
) -> List[EnterpriseAdapterRecord]:
    return service.list_adapters(language=language, include_sensitive=user.is_admin)


@router.post(
    "/datasets/build",
    response_model=DatasetBuildResult,
    summary="Curate DLP-scrubbed, prompt-guarded, IP-attested Vertex AI tuning JSONL",
    dependencies=[Depends(check_api_rate_limit)],
)
async def build_adapter_dataset(
    req: DatasetBuildRequest,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    service: EnterpriseAdapterService = Depends(get_enterprise_adapter_service),
) -> DatasetBuildResult:
    try:
        return service.build_dataset(req)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/jobs",
    response_model=TuningJobResponse,
    summary="Validate or submit a Vertex AI Model Garden supervised tuning job (Admin only)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def start_adapter_tuning_job(
    req: TuningJobRequest,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    service: EnterpriseAdapterService = Depends(get_enterprise_adapter_service),
) -> TuningJobResponse:
    try:
        return await service.start_tuning_job(req=req, actor_user_id=user.user_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc


@router.post(
    "/{adapter_id}/evaluate",
    response_model=EnterpriseAdapterRecord,
    summary="Record evaluation metrics against promotion gate thresholds (Admin only)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def evaluate_adapter(
    adapter_id: str,
    metrics: AdapterEvalMetrics,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    service: EnterpriseAdapterService = Depends(get_enterprise_adapter_service),
) -> EnterpriseAdapterRecord:
    try:
        return service.evaluate(adapter_id, metrics)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Adapter not found"
        ) from exc


@router.post(
    "/{adapter_id}/promote",
    response_model=EnterpriseAdapterRecord,
    summary="Promote an eval-passed adapter to active routing (Admin only)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def promote_adapter(
    adapter_id: str,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    service: EnterpriseAdapterService = Depends(get_enterprise_adapter_service),
) -> EnterpriseAdapterRecord:
    try:
        return service.promote(adapter_id, approver_user_id=user.user_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Adapter not found"
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post(
    "/{adapter_id}/rollback",
    response_model=EnterpriseAdapterRecord,
    summary="Roll back an active adapter to previous approved version or base model (Admin only)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def rollback_adapter(
    adapter_id: str,
    user: AuthenticatedUser = Depends(require_role(Role.ADMIN)),
    service: EnterpriseAdapterService = Depends(get_enterprise_adapter_service),
) -> EnterpriseAdapterRecord:
    try:
        return service.rollback(adapter_id, actor_user_id=user.user_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Adapter not found"
        ) from exc
