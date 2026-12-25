"""Pluggable Vertex AI Model Garden supervised tuning backend (IAM/ADC via google-genai)."""

import logging
import uuid
from abc import ABC, abstractmethod
from typing import Dict, Optional

from app.core.config import Settings, get_settings
from app.tuning.models import TuningJobRequest

logger = logging.getLogger(__name__)


class BaseVertexTuningBackend(ABC):
    @abstractmethod
    async def submit_tuning_job(self, req: TuningJobRequest) -> Dict[str, str]:
        """Returns dict with `vertex_job_name` and optional `vertex_endpoint_model`."""


class MockVertexTuningBackend(BaseVertexTuningBackend):
    """Deterministic local/test backend simulating Vertex AI Model Garden tuning jobs."""

    async def submit_tuning_job(self, req: TuningJobRequest) -> Dict[str, str]:
        settings = get_settings()
        suffix = uuid.uuid4().hex[:10]
        endpoint_id = str(int(suffix[:8], 16))
        project = settings.gcp_project_id or "local-dev-project"
        location = settings.gcp_location or "us-central1"
        return {
            "vertex_job_name": f"projects/{project}/locations/{location}/tuningJobs/{endpoint_id}",
            "vertex_endpoint_model": f"projects/{project}/locations/{location}/endpoints/{endpoint_id}",
        }


class GoogleVertexTuningBackend(BaseVertexTuningBackend):
    """Production backend invoking Vertex AI supervised tuning via google-genai IAM/ADC."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()

    async def submit_tuning_job(self, req: TuningJobRequest) -> Dict[str, str]:
        from google import genai
        from google.genai import types

        # Strictly use Vertex AI IAM/ADC — never unapproved consumer GEMINI_API_KEY
        client = genai.Client(
            vertexai=True,
            project=self.settings.gcp_project_id,
            location=self.settings.gcp_location,
        )
        adapter_size_map = {
            1: types.AdapterSize.ADAPTER_SIZE_ONE,
            2: types.AdapterSize.ADAPTER_SIZE_TWO,
            4: types.AdapterSize.ADAPTER_SIZE_FOUR,
            8: types.AdapterSize.ADAPTER_SIZE_EIGHT,
            16: types.AdapterSize.ADAPTER_SIZE_SIXTEEN,
            32: types.AdapterSize.ADAPTER_SIZE_THIRTY_TWO,
        }
        adapter_size = adapter_size_map.get(req.adapter_size)
        if adapter_size is None:
            raise ValueError(f"Unsupported Vertex AI adapter_size: {req.adapter_size}")

        job = client.tunings.tune(
            base_model=req.base_model,
            training_dataset=types.TuningDataset(gcs_uri=req.gcs_dataset_uri),
            config=types.CreateTuningJobConfig(
                epoch_count=req.epochs,
                adapter_size=adapter_size,
                tuned_model_display_name=req.display_name,
            ),
        )
        job_name = str(getattr(job, "name", "") or "")
        tuned_model = getattr(job, "tuned_model", None)
        endpoint = str(getattr(tuned_model, "endpoint", "") or "")
        logger.info("Submitted Vertex AI tuning job display_name=%s", req.display_name)
        return {
            "vertex_job_name": job_name,
            "vertex_endpoint_model": endpoint,
        }
