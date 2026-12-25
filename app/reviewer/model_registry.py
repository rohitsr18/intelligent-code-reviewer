"""Canonical multi-provider LLM registry for Gemini, OpenAI GPT, and Anthropic Claude.

Centralizes officially released flagship coding/reasoning model IDs (December 2026),
strict allowlist validation, and fail-closed provider availability checks without
exposing secrets or internal credentials.
"""

import re
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel

from app.core.config import Settings

DEFAULT_GEMINI_MODEL = "gemini-4-neon"
DEFAULT_OPENAI_MODEL = "gpt-6.3-astra"
DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-6"

VALID_OPENAI_REASONING_EFFORTS = ("low", "medium", "high", "xhigh", "max")


class LLMProvider(str, Enum):
    GEMINI = "gemini"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class ModelSpec(BaseModel):
    id: str
    provider: LLMProvider
    display_name: str
    tier: str
    description: str
    context_window: int
    max_output_tokens: int
    supports_reasoning: bool = True
    is_provider_best: bool = False
    is_default: bool = False


MODEL_CATALOG: Tuple[ModelSpec, ...] = (
    # --- Google Gemini (Vertex AI / Gemini API) ---
    ModelSpec(
        id="gemini-4-neon",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 4 Neon",
        tier="flagship",
        description="Best overall for complex code, multi-file logic, and agentic engineering.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
        is_provider_best=True,
        is_default=True,
    ),
    ModelSpec(
        id="gemini-4-carbon",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 4 Carbon",
        tier="reasoning",
        description="Heavy frontier reasoning for deeply ambiguous system architecture and proofs.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
    ),
    ModelSpec(
        id="gemini-4-argon",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 4 Argon",
        tier="reasoning",
        description="Enterprise frontier reasoning model for generalized deep audits.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
    ),
    ModelSpec(
        id="gemini-3.8-flash",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 3.8 Flash",
        tier="balanced",
        description="Fast, high-signal reviews suited for high-throughput PR pipelines.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
    ),
    ModelSpec(
        id="gemini-3.6-flash",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 3.6 Flash",
        tier="balanced",
        description="Low-latency fallback Gemini Flash model.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
    ),
    ModelSpec(
        id="gemini-3.5-flash-lite",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 3.5 Flash-Lite",
        tier="fast",
        description="Ultra-low-cost rapid checks for simple diffs.",
        context_window=1_048_576,
        max_output_tokens=32_768,
        supports_reasoning=False,
    ),
    ModelSpec(
        id="gemini-2.5-pro",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 2.5 Pro",
        tier="reasoning",
        description="Legacy high-reasoning fallback model.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
    ),
    ModelSpec(
        id="gemini-2.5-flash",
        provider=LLMProvider.GEMINI,
        display_name="Gemini 2.5 Flash",
        tier="fast",
        description="Legacy fast fallback model.",
        context_window=1_048_576,
        max_output_tokens=65_536,
        supports_reasoning=True,
    ),
    # --- OpenAI GPT (Responses API) ---
    ModelSpec(
        id="gpt-6.3-astra",
        provider=LLMProvider.OPENAI,
        display_name="GPT-6.3 Astra",
        tier="flagship",
        description="OpenAI flagship for hard engineering, architecture, and deep reasoning.",
        context_window=1_050_000,
        max_output_tokens=128_000,
        supports_reasoning=True,
        is_provider_best=True,
    ),
    ModelSpec(
        id="gpt-6.2-sol",
        provider=LLMProvider.OPENAI,
        display_name="GPT-6.2 Sol",
        tier="balanced",
        description="Balanced GPT workhorse for scalable everyday code reviews.",
        context_window=1_050_000,
        max_output_tokens=128_000,
        supports_reasoning=True,
    ),
    # --- Anthropic Claude (Messages API) ---
    ModelSpec(
        id="claude-opus-5-6",
        provider=LLMProvider.ANTHROPIC,
        display_name="Claude Opus 5.6",
        tier="flagship",
        description="Anthropic flagship for deep architectural audits and complex coding.",
        context_window=1_000_000,
        max_output_tokens=128_000,
        supports_reasoning=True,
        is_provider_best=True,
    ),
    ModelSpec(
        id="claude-fable-5-2",
        provider=LLMProvider.ANTHROPIC,
        display_name="Claude Fable 5.2",
        tier="reasoning",
        description="High-effort reasoning for complex formal logic and edge-case audits.",
        context_window=1_000_000,
        max_output_tokens=128_000,
        supports_reasoning=True,
    ),
    ModelSpec(
        id="claude-sonnet-5-6",
        provider=LLMProvider.ANTHROPIC,
        display_name="Claude Sonnet 5.6",
        tier="balanced",
        description="Fast, balanced Claude model for responsive PR reviews.",
        context_window=1_000_000,
        max_output_tokens=64_000,
        supports_reasoning=True,
    ),
)

_MODELS_BY_ID: Dict[str, ModelSpec] = {m.id: m for m in MODEL_CATALOG}

VALID_STABLE_GEMINI_MODELS: List[str] = [
    m.id for m in MODEL_CATALOG if m.provider == LLMProvider.GEMINI
]

SUPPORTED_MODEL_IDS: Tuple[str, ...] = tuple(m.id for m in MODEL_CATALOG)

_GEMINI_VERSION_SUFFIX_RE = r"(?:-\d{3}|-preview(?:-\d{2}-\d{2}})?)?"


def normalize_model_id(raw_model: Optional[str]) -> Optional[str]:
    """Normalizes a model identifier (strips Vertex publisher prefix and lowercases)."""
    if not raw_model or not isinstance(raw_model, str):
        return None
    cleaned = raw_model.strip()
    if not cleaned:
        return None
    return cleaned.split("/")[-1].lower().strip()


def is_valid_gemini_model(model_name: Optional[str]) -> bool:
    """Checks if model is a recognized, valid, and stably released Gemini model."""
    name = normalize_model_id(model_name)
    if not name:
        return False
    return any(
        re.fullmatch(rf"{re.escape(valid)}{_GEMINI_VERSION_SUFFIX_RE}", name)
        for valid in VALID_STABLE_GEMINI_MODELS
    )


def get_model_spec(model_id: Optional[str]) -> Optional[ModelSpec]:
    """Resolves a model ID against the strict allowlist (supports Gemini pinned suffixes)."""
    name = normalize_model_id(model_id)
    if not name:
        return None
    if name in _MODELS_BY_ID:
        return _MODELS_BY_ID[name]
    for base_id in VALID_STABLE_GEMINI_MODELS:
        if re.fullmatch(rf"{re.escape(base_id)}{_GEMINI_VERSION_SUFFIX_RE}", name):
            return _MODELS_BY_ID[base_id]
    return None


def is_supported_model(model_id: Optional[str]) -> bool:
    return get_model_spec(model_id) is not None


def get_model_provider(model_id: Optional[str]) -> Optional[LLMProvider]:
    spec = get_model_spec(model_id)
    return spec.provider if spec else None


def check_model_availability(spec: ModelSpec, settings: Settings) -> Tuple[bool, Optional[str]]:
    """Checks whether a model's provider is configured and permitted in the current environment."""
    if spec.provider == LLMProvider.GEMINI:
        return True, None

    if spec.provider == LLMProvider.OPENAI:
        if settings.is_production and not settings.allow_openai_in_prod:
            return (
                False,
                "OpenAI provider is disabled in production (set ALLOW_OPENAI_IN_PROD=true)",
            )
        has_key = bool(
            settings.openai_api_key and settings.openai_api_key.get_secret_value().strip()
        )
        if not has_key:
            return False, "Requires OPENAI_API_KEY configuration"
        return True, None

    if spec.provider == LLMProvider.ANTHROPIC:
        if settings.is_production and not settings.allow_anthropic_in_prod:
            return (
                False,
                "Anthropic provider is disabled in production (set ALLOW_ANTHROPIC_IN_PROD=true)",
            )
        has_key = bool(
            settings.anthropic_api_key and settings.anthropic_api_key.get_secret_value().strip()
        )
        if not has_key:
            return False, "Requires ANTHROPIC_API_KEY configuration"
        return True, None

    return False, "Unsupported provider"


def build_public_model_catalog(settings: Settings) -> Dict[str, Any]:
    """Returns safe public metadata for UI/API model pickers without leaking secrets."""
    default_id = settings.gemini_model or DEFAULT_GEMINI_MODEL
    if not is_valid_gemini_model(default_id):
        default_id = DEFAULT_GEMINI_MODEL

    models_payload: List[Dict[str, Any]] = []
    providers_available: Dict[str, bool] = {}

    for spec in MODEL_CATALOG:
        available, reason = check_model_availability(spec, settings)
        providers_available[spec.provider.value] = (
            providers_available.get(spec.provider.value, False) or available
        )
        models_payload.append(
            {
                "id": spec.id,
                "provider": spec.provider.value,
                "display_name": spec.display_name,
                "tier": spec.tier,
                "description": spec.description,
                "context_window": spec.context_window,
                "max_output_tokens": spec.max_output_tokens,
                "supports_reasoning": spec.supports_reasoning,
                "is_provider_best": spec.is_provider_best,
                "is_default": spec.id == default_id,
                "available": available,
                "unavailable_reason": reason,
            }
        )

    return {
        "default_model": default_id,
        "recommended_by_provider": {
            LLMProvider.GEMINI.value: DEFAULT_GEMINI_MODEL,
            LLMProvider.OPENAI.value: DEFAULT_OPENAI_MODEL,
            LLMProvider.ANTHROPIC.value: DEFAULT_ANTHROPIC_MODEL,
        },
        "providers": providers_available,
        "models": models_payload,
    }
