"""Flat-pricing, 7-day trial, global card brand & VPC deployment metadata (zero secret leakage)."""

import os
from typing import Any, Dict, List

from app.core.config import Settings

TRIAL_DAYS = 7

SUPPORTED_CARD_BRANDS: List[Dict[str, str]] = [
    {"id": "visa", "label": "Visa"},
    {"id": "mastercard", "label": "Mastercard"},
    {"id": "amex", "label": "American Express"},
    {"id": "discover", "label": "Discover"},
    {"id": "jcb", "label": "JCB"},
    {"id": "unionpay", "label": "UnionPay"},
    {"id": "diners", "label": "Diners Club"},
]

SUPPORTED_CARD_BRAND_IDS = frozenset(b["id"] for b in SUPPORTED_CARD_BRANDS)
CARD_BRAND_LABELS: Dict[str, str] = {b["id"]: b["label"] for b in SUPPORTED_CARD_BRANDS}

# Paid plans only — zero free tier. Every first-time customer gets a 7-day free trial.
PLAN_CATALOG: Dict[str, Dict[str, Any]] = {
    "team_flat": {
        "name": "Team Flat",
        "billing_model": "flat_team_trial",
        "trial_days": TRIAL_DAYS,
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": True,
        "features": [
            "7-day free trial included ($0.00 due today; cancel anytime before day 8)",
            "Cross-model review (Claude / Gemini / GPT) + local pre-push secret redaction",
            "Tier-1 AST pass, compressed packets, Evidence Gate & auto-resolve quiet mode",
            "Unified macOS & Windows downloads + zero per-review penalty fees",
        ],
    },
    "enterprise_vpc": {
        "name": "Enterprise VPC / Self-Hosted",
        "billing_model": "flat_enterprise_trial",
        "trial_days": TRIAL_DAYS,
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": True,
        "features": [
            "7-day free trial included ($0.00 due today; cancel anytime before day 8)",
            "Deploy inside customer VPC behind existing IAP or API Gateway",
            "AI slop, blast-radius risk routing, MCP & agentic security scanning",
            "GDPR Art. 15/17/20 export/erasure + persistent team postmortem rules",
        ],
    },
}


def build_plan_info(settings: Settings) -> Dict[str, Any]:
    raw_tier = os.environ.get("DEPLOYMENT_TIER", "team_flat").strip().lower()
    active_tier = raw_tier if raw_tier in PLAN_CATALOG else "team_flat"
    return {
        "active_tier": active_tier,
        "active_plan": PLAN_CATALOG[active_tier],
        "plans": PLAN_CATALOG,
        "trial": {
            "enabled": True,
            "free_tier_available": False,
            "trial_days": TRIAL_DAYS,
            "card_required": True,
            "supported_card_brands": SUPPORTED_CARD_BRANDS,
        },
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
