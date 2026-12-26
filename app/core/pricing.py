"""Flat-pricing, 7-day trial, global card brand & VPC deployment metadata (zero secret leakage)."""

import os
from typing import Any, Dict, List, Optional

from app.core.config import Settings

TRIAL_DAYS = 7
TRIAL_DUNNING_RETRY_OFFSETS_HOURS = (8, 24, 48)
MAX_TRIAL_PAYMENT_ATTEMPTS = len(TRIAL_DUNNING_RETRY_OFFSETS_HOURS)
BUSINESS_TOTAL_USERS_PER_SUB = 10
BUSINESS_INCLUDED_MEMBERS = BUSINESS_TOTAL_USERS_PER_SUB - 1  # 1 admin + 9 added = 10 total

SUPPORTED_CARD_BRANDS: List[Dict[str, str]] = [
    {"id": "visa", "label": "Visa", "kind": "card"},
    {"id": "mastercard", "label": "Mastercard", "kind": "card"},
    {"id": "amex", "label": "American Express", "kind": "card"},
    {"id": "jcb", "label": "JCB", "kind": "card"},
    {"id": "diners", "label": "Diners Club", "kind": "card"},
]

# Countries with live NPCI UPI merchant acceptance (including India) + RuPay acceptance.
UPI_ENABLED_COUNTRIES = frozenset(
    {"IN", "SG", "AE", "FR", "BT", "NP", "MU", "LK", "QA", "KH", "GR", "MV"}
)

REGIONAL_UPI_PAYMENT_METHODS: List[Dict[str, str]] = [
    {"id": "rupay", "label": "RuPay", "kind": "card"},
    {"id": "upi", "label": "UPI", "kind": "upi"},
]

ALL_PAYMENT_METHODS: List[Dict[str, str]] = SUPPORTED_CARD_BRANDS + REGIONAL_UPI_PAYMENT_METHODS
SUPPORTED_CARD_BRAND_IDS = frozenset(b["id"] for b in ALL_PAYMENT_METHODS)
CARD_BRAND_LABELS: Dict[str, str] = {b["id"]: b["label"] for b in ALL_PAYMENT_METHODS}


def payment_methods_for_country(country_code: Optional[str]) -> List[Dict[str, str]]:
    """Returns global cards plus RuPay & UPI for India and UPI-enabled countries."""
    cc = (country_code or "US").strip().upper()
    if cc in UPI_ENABLED_COUNTRIES:
        return list(SUPPORTED_CARD_BRANDS) + list(REGIONAL_UPI_PAYMENT_METHODS)
    return list(SUPPORTED_CARD_BRANDS)


def is_payment_method_allowed_for_country(method_id: str, country_code: Optional[str]) -> bool:
    allowed_ids = {m["id"] for m in payment_methods_for_country(country_code)}
    return (method_id or "").strip().lower() in allowed_ids


# Paid plans only — zero free tier. Every first-time customer gets a 7-day free trial.
PLAN_CATALOG: Dict[str, Dict[str, Any]] = {
    "individual": {
        "name": "Individual",
        "billing_model": "individual_trial",
        "trial_days": TRIAL_DAYS,
        "included_members": 0,
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": False,
        "features": [
            "7-day free trial ($0.00 due today; cancel anytime before day 7)",
            "1 user license with unified macOS, Windows & CI coverage",
            "Cross-model review (Claude / Gemini / GPT) + 21-type local secret redaction",
            "Tier-1 AST compression, Evidence Gate & no per-review fees from CodeClap (BYOK billed by provider)",
        ],
    },
    "business": {
        "name": "Business",
        "billing_model": "flat_business_trial",
        "trial_days": TRIAL_DAYS,
        "included_members": BUSINESS_INCLUDED_MEMBERS,
        "total_users_per_sub": BUSINESS_TOTAL_USERS_PER_SUB,
        "per_re_review_fee": 0,
        "per_file_fee": 0,
        "unlimited_local_gatekeeper": True,
        "tier1_deterministic_free": True,
        "self_hosted_vpc": True,
        "features": [
            "7-day free trial ($0.00 due today; cancel anytime before day 7)",
            f"Up to {BUSINESS_TOTAL_USERS_PER_SUB} total users per subscription (1 Admin + {BUSINESS_INCLUDED_MEMBERS} added)",
            "AI slop, blast-radius risk routing, MCP & agentic security scanning",
            "Self-hosted / VPC deployment, postmortem rules & GDPR Art. 15/17/20 endpoints",
        ],
    },
}


def build_plan_info(settings: Settings) -> Dict[str, Any]:
    raw_tier = os.environ.get("DEPLOYMENT_TIER", "business").strip().lower()
    active_tier = raw_tier if raw_tier in PLAN_CATALOG else "business"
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
