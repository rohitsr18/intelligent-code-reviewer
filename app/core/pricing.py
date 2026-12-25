"""Flat-pricing, BYOK, and VPC/self-hosted deployment plan metadata (zero secret leakage)."""

import os
from typing import Any, Dict

from app.core.config import Settings

PLAN_CATALOG: Dict[str, Dict[str, Any]] = {
    "community_byok": {
        "name": "Community / BYOK",
        "billing_model": "free_byok",
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": True,
        "features": [
            "Pre-push local Gatekeeper with client-side secret & proprietary redaction",
            "Zero-cost Tier-1 deterministic analyzers (SAST, MCP, AI Slop, Blast-Radius)",
            "Bring-Your-Own-Key (Gemini / OpenAI / Anthropic) with zero markup",
            "Model-Inversion anti-echo-chamber review toggle",
        ],
    },
    "team_flat": {
        "name": "Team Flat",
        "billing_model": "flat_team",
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": True,
        "features": [
            "Unlimited PR re-reviews and files — zero per-review penalty meters",
            "Auto-Resolve + Quiet Mode with strict Evidence Gate",
            "Persistent Team Memory & Postmortem rule engine",
            "Blast-Radius risk routing & GitHub/GitLab PR bot integration",
        ],
    },
    "enterprise_vpc": {
        "name": "Enterprise VPC / Self-Hosted",
        "billing_model": "flat_enterprise",
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": True,
        "features": [
            "Deploy inside customer VPC behind existing IAP / API Gateway",
            "Full regional data residency & 9-service fault-isolated Cloud Run mesh",
            "MCP & Agentic Security Gate + Vertex AI Enterprise Adapters",
            "GDPR Art. 15/17/20 export/erasure + HMAC-SHA256 pseudonymization",
        ],
    },
}


def build_plan_info(settings: Settings) -> Dict[str, Any]:
    raw_tier = os.environ.get("DEPLOYMENT_TIER", "community_byok").strip().lower()
    active_tier = raw_tier if raw_tier in PLAN_CATALOG else "community_byok"
    return {
        "active_tier": active_tier,
        "active_plan": PLAN_CATALOG[active_tier],
        "plans": PLAN_CATALOG,
        "metering": {
            "per_re_review_fee": 0,
            "per_file_fee": 0,
            "predictable_flat_billing": True,
        },
        "data_residency": {
            "self_hosted_vpc_ready": True,
            "region": settings.gcp_location,
            "iap_enabled": settings.iap_enabled,
            "air_gapped_tier1_supported": True,
        },
        "byok": {
            "vertex_iam_mode": not bool(settings.gemini_api_key),
            "openai_configured": bool(
                settings.openai_api_key and settings.openai_api_key.get_secret_value().strip()
            ),
            "anthropic_configured": bool(
                settings.anthropic_api_key and settings.anthropic_api_key.get_secret_value().strip()
            ),
        },
    }
