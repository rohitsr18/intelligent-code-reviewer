"""Service orchestrating Vertex AI Model Garden enterprise adapter curation, tuning, eval, promotion, and rollback."""

import logging
import uuid
from typing import List, Optional

from app.core.config import Settings, get_settings
from app.reviewer.engine import is_valid_gemini_model
from app.tuning.dataset_builder import (
    build_tuning_dataset,
    validate_dataset_sha256,
    validate_gcs_dataset_uri,
)
from app.tuning.models import (
    AdapterEvalMetrics,
    AdapterStatus,
    DatasetBuildRequest,
    DatasetBuildResult,
    EnterpriseAdapterRecord,
    TuningJobRequest,
    TuningJobResponse,
)
from app.tuning.registry import AdapterRegistry, evaluate_adapter_metrics
from app.tuning.vertex_tuner import (
    BaseVertexTuningBackend,
    GoogleVertexTuningBackend,
    MockVertexTuningBackend,
)

logger = logging.getLogger(__name__)


class EnterpriseAdapterService:
    """Coordinates DLP-clean dataset curation, tuning jobs, eval gating, and instant rollback."""

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        registry: Optional[AdapterRegistry] = None,
        backend: Optional[BaseVertexTuningBackend] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.registry = registry or AdapterRegistry()
        self._backend = backend

    def _get_backend(self) -> BaseVertexTuningBackend:
        if self._backend is not None:
            return self._backend
        if self.settings.is_production:
            return GoogleVertexTuningBackend(settings=self.settings)
        return MockVertexTuningBackend()

    def build_dataset(self, req: DatasetBuildRequest) -> DatasetBuildResult:
        return build_tuning_dataset(
            req,
            max_examples=self.settings.vertex_tuning_max_examples,
            entropy_threshold=self.settings.entropy_threshold,
        )

    async def start_tuning_job(
        self, *, req: TuningJobRequest, actor_user_id: str
    ) -> TuningJobResponse:
        if not is_valid_gemini_model(req.base_model):
            raise ValueError(f"Unsupported base_model for tuning: '{req.base_model}'")
        safe_uri = validate_gcs_dataset_uri(
            req.gcs_dataset_uri, allowed_bucket=self.settings.vertex_tuning_gcs_bucket
        )
        safe_sha = validate_dataset_sha256(req.dataset_sha256)

        adapter_id = f"adp-{uuid.uuid4().hex[:12]}"
        if req.dry_run:
            record = EnterpriseAdapterRecord(
                adapter_id=adapter_id,
                display_name=req.display_name,
                sdk_domain=req.sdk_domain.strip().lower(),
                language=req.language.strip().lower(),
                base_model=req.base_model,
                status=AdapterStatus.DRAFT,
                gcs_dataset_uri=safe_uri,
                dataset_sha256=safe_sha,
                created_by=actor_user_id,
            )
            self.registry.register(record)
            return TuningJobResponse(
                adapter=record,
                dry_run=True,
                message="Dry-run tuning plan validated. Set dry_run=false with VERTEX_TUNING_ENABLED=true to launch Vertex AI tuning job.",
            )

        if not self.settings.vertex_tuning_enabled:
            raise RuntimeError(
                "VERTEX_TUNING_ENABLED is false; live Vertex AI tuning jobs are disabled."
            )

        job_info = await self._get_backend().submit_tuning_job(req)
        record = EnterpriseAdapterRecord(
            adapter_id=adapter_id,
            display_name=req.display_name,
            sdk_domain=req.sdk_domain.strip().lower(),
            language=req.language.strip().lower(),
            base_model=req.base_model,
            status=AdapterStatus.TRAINING,
            vertex_job_name=job_info.get("vertex_job_name") or None,
            vertex_endpoint_model=job_info.get("vertex_endpoint_model") or None,
            gcs_dataset_uri=safe_uri,
            dataset_sha256=safe_sha,
            created_by=actor_user_id,
        )
        self.registry.register(record)
        logger.info(
            "AUDIT vertex_adapter_job_started actor=%s adapter_id=%s sdk=%s lang=%s",
            actor_user_id,
            adapter_id,
            record.sdk_domain,
            record.language,
        )
        return TuningJobResponse(
            adapter=record,
            dry_run=False,
            message="Vertex AI supervised tuning job submitted. Run evaluation gate before promoting.",
        )

    def evaluate(self, adapter_id: str, metrics: AdapterEvalMetrics) -> EnterpriseAdapterRecord:
        gate = evaluate_adapter_metrics(metrics, self.settings)
        return self.registry.record_evaluation(adapter_id, gate)

    def promote(self, adapter_id: str, *, approver_user_id: str) -> EnterpriseAdapterRecord:
        rec = self.registry.promote(adapter_id, approver_user_id=approver_user_id)
        logger.info(
            "AUDIT vertex_adapter_promoted actor=%s adapter_id=%s sdk=%s lang=%s",
            approver_user_id,
            adapter_id,
            rec.sdk_domain,
            rec.language,
        )
        return rec

    def rollback(self, adapter_id: str, *, actor_user_id: str) -> EnterpriseAdapterRecord:
        rec = self.registry.rollback(adapter_id)
        logger.info(
            "AUDIT vertex_adapter_rolled_back actor=%s adapter_id=%s sdk=%s lang=%s",
            actor_user_id,
            adapter_id,
            rec.sdk_domain,
            rec.language,
        )
        return rec

    def list_adapters(
        self, *, language: Optional[str] = None, include_sensitive: bool = False
    ) -> List[EnterpriseAdapterRecord]:
        items = self.registry.list_all(language=language)
        if include_sensitive:
            return items
        return [
            r.model_copy(update={"gcs_dataset_uri": None, "created_by": "enterprise-admin"})
            for r in items
        ]

    def resolve_model_for_domain(self, *, sdk_domain: str, language: str) -> str:
        """Resolves active enterprise tuned endpoint if promoted, else fails closed to base model."""
        active_endpoint = self.registry.get_active_endpoint_model(
            sdk_domain=sdk_domain, language=language
        )
        return active_endpoint or self.settings.gemini_model


_adapter_service_instance: Optional[EnterpriseAdapterService] = None


def get_enterprise_adapter_service() -> EnterpriseAdapterService:
    global _adapter_service_instance
    if _adapter_service_instance is None:
        _adapter_service_instance = EnterpriseAdapterService()
    return _adapter_service_instance
