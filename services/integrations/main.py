"""Integrations Microservice — isolated GitHub / GitLab webhooks and PR comment bot.

Sole owner of webhook secrets and SCM bot tokens. External webhook spikes cannot
starve the gateway, storage, analytics, or AI review services.
"""

from fastapi import FastAPI

from app.api.v1.integrations import router as integrations_router
from app.auth.iap import get_current_user
from app.microservices import create_service_app, require_internal_or_iap_user


def create_app() -> FastAPI:
    svc_app = create_service_app(
        "integrations",
        title="Code Sarathi — SCM Integrations Microservice",
        routers=[(integrations_router, "/api/v1")],
    )
    svc_app.dependency_overrides[get_current_user] = require_internal_or_iap_user
    return svc_app


app = create_app()
