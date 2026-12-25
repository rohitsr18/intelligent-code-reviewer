"""FastAPI webhook and status endpoints for native GitHub App & GitLab integrations."""

import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import ValidationError

from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser
from app.core.config import get_settings
from app.core.rate_limiter import check_api_rate_limit
from app.integrations.models import (
    ProviderStatus,
    PullRequestRef,
    SCMProvider,
    WebhookProcessResult,
)
from app.integrations.security import (
    verify_github_webhook_signature,
    verify_gitlab_webhook_token,
)
from app.integrations.service import IntegrationService, get_integration_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/integrations", tags=["GitHub & GitLab Integrations"])

_SUPPORTED_GH_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
_SUPPORTED_GL_ACTIONS = {"open", "update", "reopen"}


@router.get(
    "/status",
    response_model=ProviderStatus,
    summary="Report configured SCM integration status (no secrets exposed)",
    dependencies=[Depends(check_api_rate_limit)],
)
async def integration_status(
    user: AuthenticatedUser = Depends(get_current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> ProviderStatus:
    return service.get_status()


@router.post(
    "/webhooks/github",
    response_model=WebhookProcessResult,
    summary="Receive signed GitHub App pull_request webhook events",
)
async def github_webhook(
    request: Request,
    x_github_event: Optional[str] = Header(default=None, alias="X-GitHub-Event"),
    x_github_delivery: Optional[str] = Header(default=None, alias="X-GitHub-Delivery"),
    x_hub_signature_256: Optional[str] = Header(default=None, alias="X-Hub-Signature-256"),
    service: IntegrationService = Depends(get_integration_service),
) -> WebhookProcessResult:
    settings = get_settings()
    if not settings.github_app_enabled or not settings.github_webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub App integration is disabled or unconfigured",
        )

    raw_body = await request.body()
    if not verify_github_webhook_signature(
        raw_body, x_hub_signature_256, settings.github_webhook_secret.get_secret_value()
    ):
        logger.warning("AUDIT github_webhook_rejected reason=invalid_signature")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook signature",
        )

    delivery_id = (x_github_delivery or "").strip()[:128]
    if not delivery_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-GitHub-Delivery header",
        )

    if (x_github_event or "").strip().lower() != "pull_request":
        return WebhookProcessResult(
            provider=SCMProvider.GITHUB,
            delivery_id=delivery_id,
            status="ignored",
            reason="Unsupported event type",
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object",
        )

    action = str(payload.get("action") or "").lower()
    if action not in _SUPPORTED_GH_ACTIONS:
        return WebhookProcessResult(
            provider=SCMProvider.GITHUB,
            delivery_id=delivery_id,
            status="ignored",
            reason=f"Ignored pull_request action '{action[:32]}'",
        )

    pr = payload.get("pull_request") or {}
    repo = payload.get("repository") or {}
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    head_repo = head.get("repo") or {}
    full_name = str(repo.get("full_name") or "")
    head_full_name = str(head_repo.get("full_name") or full_name)
    is_fork = bool(head_repo.get("fork")) or (head_full_name.lower() != full_name.lower())
    inst_id = (payload.get("installation") or {}).get("id")

    try:
        pr_ref = PullRequestRef(
            provider=SCMProvider.GITHUB,
            repo_full_name=full_name,
            number=int(pr.get("number") or 0),
            head_sha=str(head.get("sha") or ""),
            base_sha=str(base.get("sha") or "") or None,
            base_ref=str(base.get("ref") or "main"),
            head_ref=str(head.get("ref") or "feature"),
            title=str(pr.get("title") or "")[:500],
            installation_id=(
                int(inst_id) if isinstance(inst_id, int) and not isinstance(inst_id, bool) else None
            ),
            is_fork=is_fork,
        )
    except (ValidationError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid GitHub pull request webhook metadata",
        ) from exc
    return await service.process_github_pr(pr_ref=pr_ref, delivery_id=delivery_id)


@router.post(
    "/webhooks/gitlab",
    response_model=WebhookProcessResult,
    summary="Receive verified GitLab Merge Request webhook events",
)
async def gitlab_webhook(
    request: Request,
    x_gitlab_event: Optional[str] = Header(default=None, alias="X-Gitlab-Event"),
    x_gitlab_token: Optional[str] = Header(default=None, alias="X-Gitlab-Token"),
    x_gitlab_event_uuid: Optional[str] = Header(default=None, alias="X-Gitlab-Event-UUID"),
    service: IntegrationService = Depends(get_integration_service),
) -> WebhookProcessResult:
    settings = get_settings()
    if not settings.gitlab_integration_enabled or not settings.gitlab_webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitLab integration is disabled or unconfigured",
        )

    if not verify_gitlab_webhook_token(
        x_gitlab_token, settings.gitlab_webhook_secret.get_secret_value()
    ):
        logger.warning("AUDIT gitlab_webhook_rejected reason=invalid_token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitLab webhook token",
        )

    delivery_id = (x_gitlab_event_uuid or "").strip()[:128]
    if not delivery_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-Gitlab-Event-UUID header",
        )

    if (x_gitlab_event or "").strip().lower() != "merge request hook":
        return WebhookProcessResult(
            provider=SCMProvider.GITLAB,
            delivery_id=delivery_id,
            status="ignored",
            reason="Unsupported event type",
        )

    raw_body = await request.body()
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object",
        )

    attrs = payload.get("object_attributes") or {}
    action = str(attrs.get("action") or "").lower()
    if action not in _SUPPORTED_GL_ACTIONS:
        return WebhookProcessResult(
            provider=SCMProvider.GITLAB,
            delivery_id=delivery_id,
            status="ignored",
            reason=f"Ignored merge request action '{action[:32]}'",
        )

    project = payload.get("project") or {}
    source_pid = attrs.get("source_project_id")
    target_pid = attrs.get("target_project_id")
    is_fork = bool(source_pid and target_pid and source_pid != target_pid)
    last_commit = attrs.get("last_commit") or {}

    try:
        pr_ref = PullRequestRef(
            provider=SCMProvider.GITLAB,
            repo_full_name=str(project.get("path_with_namespace") or ""),
            number=int(attrs.get("iid") or 0),
            head_sha=str(last_commit.get("id") or ""),
            base_ref=str(attrs.get("target_branch") or "main"),
            head_ref=str(attrs.get("source_branch") or "feature"),
            title=str(attrs.get("title") or "")[:500],
            is_fork=is_fork,
        )
    except (ValidationError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid GitLab merge request webhook metadata",
        ) from exc
    return await service.process_gitlab_mr(pr_ref=pr_ref, delivery_id=delivery_id)
