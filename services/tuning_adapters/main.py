"""Tuning Adapters Microservice — isolated Vertex AI Model Garden fine-tuning and registry.

Admin-only service keeping dataset building and tuning job traffic isolated from live reviews.
"""

from fastapi import FastAPI

from app.api.v1.adapters import router as adapters_router
from app.auth.iap import get_current_user
from app.microservices import create_service_app, require_internal_or_iap_user


def create_app() -> FastAPI:
    svc_app = create_service_app(
        "tuning-adapters",
        title="Code Sarathi — Tuning Adapters Microservice",
        routers=[(adapters_router, "/api/v1")],
    )
    svc_app.dependency_overrides[get_current_user] = require_internal_or_iap_user
    return svc_app


app = create_app()
