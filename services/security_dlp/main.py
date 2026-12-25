"""Security & DLP Microservice — stateless pre-LLM secret/PII scrubbing and PromptGuard.

Zero database, LLM, or external network permissions. Protected by internal service auth.
"""

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel, Field

from app.api.v1.review import enforce_code_payload_limits
from app.microservices import create_service_app, verify_internal_request
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import get_cached_sanitizer


class SanitizeRequest(BaseModel):
    code: str
    filename: Optional[str] = None
    context: Optional[str] = None


class SanitizeResponse(BaseModel):
    original_line_count: int
    sanitized_code: str
    redactions: List[Dict[str, Any]] = Field(default_factory=list)
    redactions_count: int = 0
    has_secrets: bool = False
    has_pii: bool = False
    sanitized_filename: Optional[str] = None
    sanitized_context: Optional[str] = None


class PromptGuardRequest(BaseModel):
    code: str
    context: Optional[str] = None
    language: str = "text"
    nonce: Optional[str] = None


class PromptGuardResponse(BaseModel):
    is_safe: bool
    risk_score: float
    flags: List[str] = Field(default_factory=list)
    secured_prompt: str
    sanitized_context: str = ""


def _build_router() -> APIRouter:
    router = APIRouter(
        prefix="/internal/v1/dlp",
        tags=["security-dlp"],
        dependencies=[Depends(verify_internal_request)],
    )

    @router.post("/sanitize", response_model=SanitizeResponse)
    async def sanitize_payload(req: SanitizeRequest) -> SanitizeResponse:
        enforce_code_payload_limits(req.code)

        def _run() -> SanitizeResponse:
            sanitizer = get_cached_sanitizer()
            res = sanitizer.sanitize(req.code)
            return SanitizeResponse(
                original_line_count=res.original_line_count,
                sanitized_code=res.sanitized_code,
                redactions=[r.model_dump() for r in res.redactions],
                redactions_count=res.total_redactions,
                has_secrets=res.has_secrets,
                has_pii=res.has_pii,
                sanitized_filename=(
                    sanitizer.sanitize_metadata(req.filename) if req.filename is not None else None
                ),
                sanitized_context=(
                    sanitizer.sanitize_metadata(req.context) if req.context is not None else None
                ),
            )

        return await asyncio.to_thread(_run)

    @router.post("/guard", response_model=PromptGuardResponse)
    async def guard_prompt(req: PromptGuardRequest) -> PromptGuardResponse:
        enforce_code_payload_limits(req.code)

        def _run() -> PromptGuardResponse:
            guard = PromptGuard()
            res = guard.inspect_and_wrap(
                code=req.code,
                language=req.language,
                context=req.context or "",
                nonce=req.nonce,
            )
            return PromptGuardResponse(
                is_safe=res.is_safe,
                risk_score=res.risk_score,
                flags=list(res.flags),
                secured_prompt=res.secured_prompt,
                sanitized_context=res.sanitized_context,
            )

        return await asyncio.to_thread(_run)

    return router


def create_app() -> FastAPI:
    return create_service_app(
        "security-dlp",
        title="Code Sarathi — Security & DLP Microservice",
        routers=[(_build_router(), "")],
    )


app = create_app()
