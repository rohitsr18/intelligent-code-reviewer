"""Hardened HTTPS clients for OpenAI GPT (Responses API) and Anthropic Claude (Messages API).

Enforces hardcoded HTTPS vendor endpoints (zero SSRF), disables redirects, applies strict
timeouts, omits incompatible sampling parameters when reasoning is active, and never logs
API keys, headers, or untrusted source code.
"""

import json
import logging
from typing import Any, Dict, Optional

import httpx

from app.reviewer.models import LLMReviewOutput

logger = logging.getLogger(__name__)

OPENAI_RESPONSES_URL = "https://api.openai.com/v1/responses"
ANTHROPIC_MESSAGES_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_API_VERSION = "2023-06-01"
PROVIDER_TIMEOUT_SECONDS = 60.0


def _json_schema_instruction() -> str:
    schema_str = json.dumps(LLMReviewOutput.model_json_schema(), separators=(",", ":"))
    return (
        "\n\nOUTPUT CONTRACT: Return ONLY a single valid JSON object (no markdown fences, "
        "no surrounding prose) conforming strictly to this JSON Schema:\n"
        f"{schema_str}"
    )


def extract_openai_response_text(payload: Dict[str, Any]) -> str:
    """Extracts assistant text cleanly from an OpenAI Responses API JSON payload."""
    direct = payload.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct
    chunks = []
    for item in payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        if item.get("type") != "message":
            continue
        for block in item.get("content") or []:
            if isinstance(block, dict) and block.get("type") in ("output_text", "text"):
                txt = block.get("text")
                if isinstance(txt, str):
                    chunks.append(txt)
    return "\n".join(chunks).strip()


def extract_anthropic_response_text(payload: Dict[str, Any]) -> str:
    """Extracts assistant text from an Anthropic Messages API payload (skips thinking blocks)."""
    chunks = []
    for block in payload.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            txt = block.get("text")
            if isinstance(txt, str):
                chunks.append(txt)
    return "\n".join(chunks).strip()


class ProviderHTTPStatusError(RuntimeError):
    """Sanitized upstream HTTP error without leaking response bodies or credentials."""

    def __init__(self, provider: str, status_code: int) -> None:
        self.provider = provider
        self.status_code = status_code
        super().__init__(f"{provider} API returned HTTP {status_code}")


async def invoke_openai_review(
    *,
    api_key: str,
    model: str,
    system_instruction: str,
    prompt: str,
    max_output_tokens: int = 16_384,
    reasoning_effort: str = "high",
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> str:
    """Calls OpenAI Responses API over hardcoded HTTPS with reasoning enabled."""
    if not api_key or not api_key.strip():
        raise ValueError("OPENAI_API_KEY is missing")

    body: Dict[str, Any] = {
        "model": model,
        "instructions": system_instruction + _json_schema_instruction(),
        "input": [{"role": "user", "content": prompt}],
        "reasoning": {"effort": reasoning_effort},
        "max_output_tokens": max(1024, min(max_output_tokens, 128_000)),
        "text": {"format": {"type": "json_object"}},
    }
    headers = {
        "Authorization": f"Bearer {api_key.strip()}",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(
        timeout=PROVIDER_TIMEOUT_SECONDS,
        follow_redirects=False,
        transport=transport,
    ) as client:
        resp = await client.post(OPENAI_RESPONSES_URL, headers=headers, json=body)

    if resp.status_code >= 400:
        logger.warning("OpenAI review request failed status=%d model=%s", resp.status_code, model)
        raise ProviderHTTPStatusError("openai", resp.status_code)

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Malformed OpenAI JSON response envelope")
    return extract_openai_response_text(data)


async def invoke_anthropic_review(
    *,
    api_key: str,
    model: str,
    system_instruction: str,
    prompt: str,
    max_tokens: int = 16_384,
    use_adaptive_thinking: bool = True,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> str:
    """Calls Anthropic Messages API over hardcoded HTTPS with optional adaptive thinking."""
    if not api_key or not api_key.strip():
        raise ValueError("ANTHROPIC_API_KEY is missing")

    body: Dict[str, Any] = {
        "model": model,
        "system": system_instruction + _json_schema_instruction(),
        "max_tokens": max(1024, min(max_tokens, 64_000)),
        "messages": [{"role": "user", "content": prompt}],
    }
    if use_adaptive_thinking:
        body["thinking"] = {"type": "adaptive"}

    headers = {
        "x-api-key": api_key.strip(),
        "anthropic-version": ANTHROPIC_API_VERSION,
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(
        timeout=PROVIDER_TIMEOUT_SECONDS,
        follow_redirects=False,
        transport=transport,
    ) as client:
        resp = await client.post(ANTHROPIC_MESSAGES_URL, headers=headers, json=body)

    if resp.status_code == 400 and use_adaptive_thinking:
        # Retry cleanly without adaptive thinking if an upstream tier rejects the parameter
        logger.warning(
            "Anthropic model %s returned 400 with adaptive thinking; retrying without thinking.",
            model,
        )
        return await invoke_anthropic_review(
            api_key=api_key,
            model=model,
            system_instruction=system_instruction,
            prompt=prompt,
            max_tokens=max_tokens,
            use_adaptive_thinking=False,
            transport=transport,
        )

    if resp.status_code >= 400:
        logger.warning(
            "Anthropic review request failed status=%d model=%s", resp.status_code, model
        )
        raise ProviderHTTPStatusError("anthropic", resp.status_code)

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Malformed Anthropic JSON response envelope")
    return extract_anthropic_response_text(data)
