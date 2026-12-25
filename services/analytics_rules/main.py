"""Analytics & Team Rules Microservice — sole owner of BigQuery and ANALYTICS_PSEUDONYM_KEY.

Owns /api/v1/rules/* and internal telemetry ingestion, rule enrichment, GDPR export, and erasure.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, FastAPI, Query
from pydantic import BaseModel, Field

from app.analytics.models import ReviewAnalyticsEvent
from app.analytics.service import HistoricalLearningService, get_historical_learning_service
from app.api.v1.rules import router as rules_router
from app.auth.iap import get_current_user
from app.microservices import (
    create_service_app,
    require_internal_or_iap_user,
    verify_internal_request,
)


class AnalyticsEraseRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    user_email: str = Field(default="", max_length=254)


class EnrichmentRulesResponse(BaseModel):
    language: str
    rules: List[Dict[str, Any]] = Field(default_factory=list)
    prompt_instructions: List[str] = Field(default_factory=list)


def _build_internal_router() -> APIRouter:
    router = APIRouter(
        prefix="/internal/v1/analytics",
        tags=["analytics-internal"],
        dependencies=[Depends(verify_internal_request)],
    )

    @router.get("/rules", response_model=EnrichmentRulesResponse)
    async def get_rules_for_prompt(
        language: str = Query(default="python", min_length=1, max_length=32),
        learning: HistoricalLearningService = Depends(get_historical_learning_service),
    ) -> EnrichmentRulesResponse:
        rules = await learning.get_enrichment_rules(language=language)
        return EnrichmentRulesResponse(
            language=language,
            rules=[r.model_dump(mode="json") for r in rules],
            prompt_instructions=learning.format_rules_for_prompt(rules),
        )

    @router.post("/events")
    async def ingest_event(
        event: ReviewAnalyticsEvent,
        learning: HistoricalLearningService = Depends(get_historical_learning_service),
    ) -> Dict[str, Any]:
        ok = await learning.backend.insert_analytics_event(event)
        return {"recorded": bool(ok), "review_id": event.review_id}

    @router.get("/export")
    async def export_events(
        user_id: str = Query(min_length=1, max_length=128),
        learning: HistoricalLearningService = Depends(get_historical_learning_service),
    ) -> Dict[str, Any]:
        events = await learning.export_user_telemetry(user_id)
        return {"user_id": user_id, "telemetry_events": events}

    @router.post("/erase")
    async def erase_user_analytics(
        req: AnalyticsEraseRequest,
        learning: HistoricalLearningService = Depends(get_historical_learning_service),
    ) -> Dict[str, Any]:
        return await learning.delete_user_telemetry(req.user_id, user_email=req.user_email)

    return router


def create_app(
    *,
    learning_service: Optional[HistoricalLearningService] = None,
) -> FastAPI:
    svc_app = create_service_app(
        "analytics-rules",
        title="Code Sarathi — Analytics & Rules Microservice",
        routers=[
            (rules_router, "/api/v1"),
            (_build_internal_router(), ""),
        ],
    )
    svc_app.dependency_overrides[get_current_user] = require_internal_or_iap_user
    if learning_service is not None:
        svc_app.dependency_overrides[get_historical_learning_service] = lambda: learning_service
    return svc_app


app = create_app()
