"""Authoritative public website plan pricing, indicative FX conversion, and OS platform metadata.

All checkout quotes and subscriptions MUST compute amounts from this module on the server so
client-side payloads can never tamper with plan pricing, discounts, or tax rates.
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Dict, List, Optional, Tuple

from app.admin.fx import FxSnapshot, get_effective_fx_snapshot
from app.admin.geo import GEO_DISCLAIMER
from app.admin.tax import COUNTRY_TAX_PROFILES, calculate_tax, get_country_tax_profile
from app.core.pricing import (
    BUSINESS_INCLUDED_MEMBERS,
    BUSINESS_TOTAL_USERS_PER_SUB,
    CARD_BRAND_LABELS,
    PLAN_CATALOG,
    TRIAL_DAYS,
    TRIAL_DUNNING_RETRY_OFFSETS_HOURS,
    UPI_ENABLED_COUNTRIES,
    payment_methods_for_country,
)

logger = logging.getLogger(__name__)

# Optional per-country USD-cent baseline overrides (e.g., PPP regional pricing).
# Leave empty for FX parity; configure via REGIONAL_PRICING_OVERRIDES_JSON in deployment.
REGIONAL_PRICE_USD_CENTS: Dict[str, Dict[str, int]] = {}

# Base monthly price per subscription unit (in USD cents) — 7-day free trial included.
# `individual`: 1 user only. `business`: $160/mo for 10 total users (1 admin + 9 added users).
PLAN_BASE_PRICE_USD_CENTS: Dict[str, int] = {
    "individual": 2400,  # $24.00 / month baseline (1 user)
    "business": 16000,  # $160.00 / month baseline per subscription (10 users incl. admin)
}

PLAN_MIN_SEATS: Dict[str, int] = {
    "individual": 1,
    "business": 1,
}

PLAN_MAX_SEATS: Dict[str, int] = {
    "individual": 1,
    "business": 1000,
}

PLAN_INCLUDED_MEMBERS: Dict[str, int] = {
    "individual": 0,
    "business": BUSINESS_INCLUDED_MEMBERS,
}

PLAN_TOTAL_USERS_PER_SUB: Dict[str, int] = {
    "individual": 1,
    "business": BUSINESS_TOTAL_USERS_PER_SUB,
}

# Annual billing discount in basis points (1500 bps = 15% off 12-month subtotal)
ANNUAL_DISCOUNT_BPS = 1500

# Indicative FX multipliers relative to 1 USD (display/baseline conversion; confirm exact FX on invoice)
FX_RATES_FROM_USD: Dict[str, str] = {
    "USD": "1.00",
    "INR": "84.00",
    "EUR": "0.92",
    "GBP": "0.79",
    "CAD": "1.39",
    "AUD": "1.52",
    "NZD": "1.66",
    "SGD": "1.34",
    "JPY": "153.00",
    "KRW": "1385.00",
    "AED": "3.67",
    "SAR": "3.75",
    "CHF": "0.88",
    "NOK": "10.90",
    "SEK": "10.60",
    "DKK": "6.86",
    "PLN": "4.02",
    "MYR": "4.45",
    "IDR": "15800.00",
    "PHP": "58.20",
    "THB": "34.50",
    "VND": "25300.00",
    "BRL": "5.75",
    "MXN": "20.10",
    "ZAR": "18.10",
}

FX_DISCLAIMER = (
    "Local-currency prices convert USD baselines using live market exchange rates "
    "(reusing the last recorded live rate if the feed is temporarily unavailable). "
    "Final statutory taxes are confirmed at checkout."
)

PLATFORM_CATALOG: Dict[str, Dict[str, Any]] = {
    "macos": {
        "id": "macos",
        "name": "macOS",
        "subtitle": "Apple Silicon (M1–M4) & Intel x64",
        "requirements": "macOS 13+ • Python 3.11+ • Git • Optional VS Code / Cloud Shell",
        "shell": "Terminal (zsh)",
        "install_command": (
            "python3 -m venv .venv && source .venv/bin/activate && "
            "pip install -r requirements.txt && "
            "python scripts/pr_review_bot.py --tier1-only --dry-run-payload"
        ),
        "launch_command": "uvicorn app.main:app --host 127.0.0.1 --port 8080",
        "highlights": [
            "Pre-push Git hook redacts .env tokens and proprietary blocks locally before leaving your Mac",
            "Tier-1 deterministic SAST, AI slop, MCP, and blast-radius checks run at zero token cost",
            "Unified Review Packet sends AST signatures and callers instead of raw boilerplate",
            "Self-hosted Docker Desktop / OrbStack deployment ready inside your VPC",
        ],
    },
    "windows": {
        "id": "windows",
        "name": "Windows",
        "subtitle": "Windows 11 / 10 (x64 & ARM64)",
        "requirements": "Windows 10/11 • PowerShell 5.1/7+ • Python 3.11+ • Git",
        "shell": "PowerShell",
        "install_command": (
            "py -3.11 -m venv .venv; .\\.venv\\Scripts\\Activate.ps1; "
            "pip install -r requirements.txt; "
            "python scripts\\pr_review_bot.py --tier1-only --dry-run-payload"
        ),
        "launch_command": "uvicorn app.main:app --host 127.0.0.1 --port 8080",
        "highlights": [
            "PowerShell and Git Bash pre-push hook with local secret redaction before upload",
            "Runs in Windows Terminal, VS Code, and WSL2 enterprise workstations",
            "Tier-1 static checks execute locally without burning LLM token budgets",
            "Self-hosted Docker Desktop / WSL2 configuration included for regulated teams",
        ],
    },
    "both": {
        "id": "both",
        "name": "macOS + Windows",
        "subtitle": "Cross-Platform Engineering Teams",
        "requirements": "Mixed macOS, Windows, and Linux developer workstations",
        "shell": "zsh / PowerShell / bash",
        "install_command": (
            "python scripts/pr_review_bot.py --tier1-only --model-inversion --dry-run-payload"
        ),
        "launch_command": "uvicorn app.main:app --host 127.0.0.1 --port 8080",
        "highlights": [
            "Shared repository rules and postmortem memory across Mac, Windows, and CI",
            "Single flat subscription covers both OS builds with no CodeClap re-review fees (BYOK billed by provider)",
            "GitHub and GitLab PR review bot with evidence-gated quiet mode",
            "Country-aware tax quoting and server-verified pricing floors at checkout",
        ],
    },
}

FEATURE_PILLARS: List[Dict[str, Any]] = [
    {
        "group": "review",
        "tag": "Anti-Echo-Chamber",
        "title": "Cross-Model Review",
        "summary": (
            "Avoid single-model blind spots by routing code written by one model family "
            "(Claude, Gemini, or GPT) to a different family for review."
        ),
    },
    {
        "group": "security",
        "tag": "Client-Side DLP",
        "title": "Local Pre-Push Redaction",
        "summary": (
            "Run deterministic checks before pushing and mask 15+ secret patterns plus "
            "PROPRIETARY_BEGIN..END blocks locally before any payload reaches an LLM."
        ),
    },
    {
        "group": "efficiency",
        "tag": "Zero-Token Tier 1",
        "title": "Tier-1 AST Pass & Compressed Packets",
        "summary": (
            "Catch static, lint, and syntax issues locally at zero token cost first, then send "
            "AST signatures, imports, and callers instead of raw implementation boilerplate."
        ),
    },
    {
        "group": "signal",
        "tag": "Low Noise",
        "title": "Evidence Gate & Quiet Mode",
        "summary": (
            "Drop speculative comments that fail to cite a concrete line, hunk, or caller. "
            "Minor nitpicks fold into one digest and auto-resolve after follow-up fixes."
        ),
    },
    {
        "group": "security",
        "tag": "AI-Native Risk",
        "title": "AI Slop & MCP Security Checks",
        "summary": (
            "Flag dead code, redundant abstractions, unknown APIs, untested branches, "
            "prompt-injection vectors, and overly permissive MCP tool scopes."
        ),
    },
    {
        "group": "governance",
        "tag": "Merge Control",
        "title": "Blast-Radius & Postmortem Rules",
        "summary": (
            "Combine import/caller graphs with git churn to rank PR risk (Low / Medium / High), "
            "and convert incident notes or dismissed replies into persistent repo rules."
        ),
    },
]


def parse_regional_pricing_overrides(raw_json: Optional[str]) -> Dict[str, Dict[str, int]]:
    """Safely parses REGIONAL_PRICING_OVERRIDES_JSON into {COUNTRY: {plan_tier: usd_cents}}."""
    if not raw_json or not raw_json.strip():
        return {}
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        logger.warning("Invalid REGIONAL_PRICING_OVERRIDES_JSON; ignoring overrides.")
        return {}
    if not isinstance(parsed, dict):
        logger.warning("REGIONAL_PRICING_OVERRIDES_JSON must be a JSON object; ignoring.")
        return {}
    cleaned: Dict[str, Dict[str, int]] = {}
    for raw_cc, plans in parsed.items():
        if not isinstance(raw_cc, str) or not isinstance(plans, dict):
            continue
        cc = raw_cc.strip().upper()
        if cc not in COUNTRY_TAX_PROFILES:
            continue
        plan_map: Dict[str, int] = {}
        for tier, raw_cents in plans.items():
            if tier not in PLAN_BASE_PRICE_USD_CENTS:
                continue
            if (
                isinstance(raw_cents, int)
                and not isinstance(raw_cents, bool)
                and 0 <= raw_cents <= 100_000_000
            ):
                plan_map[tier] = raw_cents
        if plan_map:
            cleaned[cc] = plan_map
    return cleaned


def compute_usd_baseline_cents(
    plan_tier: str,
    country_code: str,
    *,
    regional_overrides: Optional[Dict[str, Dict[str, int]]] = None,
) -> int:
    """Returns the authoritative USD-cent monthly baseline for a plan in a country."""
    if plan_tier not in PLAN_BASE_PRICE_USD_CENTS:
        raise ValueError(f"Unsupported plan_tier '{plan_tier}'.")
    norm_cc = (country_code or "US").strip().upper()
    if regional_overrides and norm_cc in regional_overrides:
        override = regional_overrides[norm_cc].get(plan_tier)
        if override is not None:
            return override
    if norm_cc in REGIONAL_PRICE_USD_CENTS:
        override = REGIONAL_PRICE_USD_CENTS[norm_cc].get(plan_tier)
        if override is not None:
            return override
    return PLAN_BASE_PRICE_USD_CENTS[plan_tier]


def convert_usd_cents_to_local_minor(
    usd_cents: int,
    country_code: str,
    *,
    fx_rates: Optional[Dict[str, str]] = None,
) -> int:
    """Converts a USD-cent amount into the target country's ISO 4217 minor unit."""
    if usd_cents == 0:
        return 0
    profile = get_country_tax_profile(country_code)
    rate_map = fx_rates if fx_rates is not None else FX_RATES_FROM_USD
    fx = Decimal(rate_map.get(profile.currency, FX_RATES_FROM_USD.get(profile.currency, "1.00")))
    usd_major = Decimal(usd_cents) / Decimal(100)
    local_major = usd_major * fx
    factor = Decimal(10) ** profile.minor_unit_exponent
    return int((local_major * factor).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def resolve_unit_price_with_geo_floor(
    plan_tier: str,
    billing_country_code: str,
    *,
    detected_country_code: Optional[str] = None,
    geo_detected: bool = False,
    regional_overrides: Optional[Dict[str, Dict[str, int]]] = None,
    fx_rates: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, bool, bool]:
    """Prevents regional price bypass by charging max(billing_country, detected_geo_country).

    Returns (unit_monthly_minor, pricing_country_code, price_floor_applied, geo_mismatch).
    """
    billing_cc = (billing_country_code or "US").strip().upper()
    billing_usd = compute_usd_baseline_cents(
        plan_tier, billing_cc, regional_overrides=regional_overrides
    )
    if not geo_detected or not detected_country_code:
        return (
            convert_usd_cents_to_local_minor(billing_usd, billing_cc, fx_rates=fx_rates),
            billing_cc,
            False,
            False,
        )

    det_cc = detected_country_code.strip().upper()
    mismatch = det_cc != billing_cc
    det_usd = compute_usd_baseline_cents(plan_tier, det_cc, regional_overrides=regional_overrides)
    if mismatch and det_usd > billing_usd:
        return (
            convert_usd_cents_to_local_minor(det_usd, billing_cc, fx_rates=fx_rates),
            det_cc,
            True,
            True,
        )
    return (
        convert_usd_cents_to_local_minor(billing_usd, billing_cc, fx_rates=fx_rates),
        billing_cc,
        False,
        mismatch,
    )


def compute_unit_price_minor(
    plan_tier: str,
    country_code: str,
    *,
    regional_overrides: Optional[Dict[str, Dict[str, int]]] = None,
    fx_rates: Optional[Dict[str, str]] = None,
) -> int:
    """Converts USD baseline monthly unit price into the country's ISO 4217 minor unit."""
    usd_cents = compute_usd_baseline_cents(
        plan_tier, country_code, regional_overrides=regional_overrides
    )
    return convert_usd_cents_to_local_minor(usd_cents, country_code, fx_rates=fx_rates)


def build_public_quote(
    *,
    plan_tier: str,
    country_code: str,
    seats: int,
    billing_cycle: str = "monthly",
    platform: str = "both",
    seller_country_code: str = "US",
    customer_tax_id: Optional[str] = None,
    is_b2b: bool = False,
    detected_country_code: Optional[str] = None,
    geo_source: str = "fallback_default",
    geo_detected: bool = False,
    geo_price_protection_mode: str = "highest_of_geo_and_billing",
    regional_overrides: Optional[Dict[str, Dict[str, int]]] = None,
    trial_eligible: bool = True,
    card_brand: Optional[str] = None,
    fx_snapshot: Optional[FxSnapshot] = None,
) -> Dict[str, Any]:
    """Computes an authoritative server-side plan + anti-arbitrage floor + checkout tax quote."""
    if plan_tier not in PLAN_CATALOG:
        raise ValueError(f"Unsupported plan_tier '{plan_tier}'.")
    cycle = billing_cycle.strip().lower()
    if cycle not in ("monthly", "annual"):
        raise ValueError("billing_cycle must be 'monthly' or 'annual'.")
    plat = platform.strip().lower()
    if plat not in PLATFORM_CATALOG:
        raise ValueError("platform must be 'macos', 'windows', or 'both'.")

    billing_cc = (country_code or "US").strip().upper()
    det_cc = (
        detected_country_code.strip().upper()
        if (detected_country_code and detected_country_code.strip().upper() in COUNTRY_TAX_PROFILES)
        else billing_cc
    )
    det_profile = get_country_tax_profile(det_cc)

    snap = fx_snapshot or get_effective_fx_snapshot(FX_RATES_FROM_USD)
    billing_profile = get_country_tax_profile(billing_cc)
    fx_rate_used = snap.rates.get(
        billing_profile.currency, FX_RATES_FROM_USD.get(billing_profile.currency, "1.00")
    )
    min_seats = PLAN_MIN_SEATS[plan_tier]
    max_seats = PLAN_MAX_SEATS[plan_tier]
    safe_seats = max(min_seats, min(int(seats), max_seats))
    included_per_sub = PLAN_INCLUDED_MEMBERS[plan_tier]
    total_users_per_sub = PLAN_TOTAL_USERS_PER_SUB[plan_tier]
    total_users = total_users_per_sub * safe_seats
    max_member_users = max(0, total_users - 1) if plan_tier == "business" else 0
    unit_monthly_minor, pricing_cc, price_floor_applied, geo_mismatch = (
        resolve_unit_price_with_geo_floor(
            plan_tier,
            billing_cc,
            detected_country_code=det_cc,
            geo_detected=geo_detected,
            regional_overrides=regional_overrides,
            fx_rates=snap.rates,
        )
    )

    if cycle == "annual":
        gross_minor = unit_monthly_minor * safe_seats * 12
        discount_dec = (Decimal(gross_minor) * Decimal(ANNUAL_DISCOUNT_BPS)) / Decimal(10_000)
        discount_minor = int(discount_dec.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        subtotal_minor = gross_minor - discount_minor
    else:
        gross_minor = unit_monthly_minor * safe_seats
        discount_minor = 0
        subtotal_minor = gross_minor

    # Tax is ALWAYS calculated using the user's selected billing country at checkout.
    tax = calculate_tax(
        subtotal_minor=subtotal_minor,
        country_code=billing_cc,
        seller_country_code=seller_country_code,
        customer_tax_id=customer_tax_id,
        is_b2b=is_b2b,
    )
    if price_floor_applied:
        geo_price_note = (
            f"Location detected as {det_profile.country_name} ({det_cc}). "
            f"To prevent regional price bypass, plan pricing uses the higher {pricing_cc} baseline, "
            f"while {tax['tax_name']} is calculated for your selected billing country ({billing_cc})."
        )
    elif geo_mismatch:
        geo_price_note = (
            f"Location detected as {det_profile.country_name} ({det_cc}). "
            f"{tax['tax_name']} is calculated for your selected billing country ({billing_cc})."
        )
    else:
        geo_price_note = ""

    eff_trial_days = TRIAL_DAYS if trial_eligible else 0
    now_utc = datetime.now(timezone.utc)
    trial_end_dt = now_utc + timedelta(days=eff_trial_days)
    first_charge_dt = (
        trial_end_dt + timedelta(hours=TRIAL_DUNNING_RETRY_OFFSETS_HOURS[0])
        if eff_trial_days > 0
        else now_utc
    )
    due_today_minor = 0 if eff_trial_days > 0 else tax["total_minor"]
    brand_label = CARD_BRAND_LABELS.get((card_brand or "").strip().lower(), "credit card")
    if eff_trial_days > 0:
        trial_disclosure = (
            f"{eff_trial_days}-day free trial ({tax['currency']} 0 due today). "
            f"Cancel anytime before day 7 ({trial_end_dt.date().isoformat()}). "
            f"If not canceled, your tokenized {brand_label} will be charged automatically on "
            f"day 8 ({first_charge_dt.date().isoformat()}, 8h after day 7) for the {cycle} plan "
            f"plus applicable {tax['tax_name']}. Failed charges retry at 8h, 24h, and 48h after "
            "day 7; after 3 failed attempts the subscription is canceled automatically on day 9."
        )
    else:
        trial_disclosure = (
            "Your account has already used its 7-day free trial. Billing starts immediately "
            f"on your tokenized {brand_label} upon payment confirmation."
        )

    return {
        "plan_tier": plan_tier,
        "plan_name": PLAN_CATALOG[plan_tier]["name"],
        "platform": plat,
        "platform_name": PLATFORM_CATALOG[plat]["name"],
        "billing_cycle": cycle,
        "seats": safe_seats,
        "min_seats": min_seats,
        "max_seats": max_seats,
        "included_members_per_sub": included_per_sub,
        "total_users_per_sub": total_users_per_sub,
        "total_users": total_users,
        "max_member_users": max_member_users,
        "unit_monthly_minor": unit_monthly_minor,
        "trial_days": eff_trial_days,
        "trial_eligible": bool(trial_eligible),
        "trial_ends_at": trial_end_dt.isoformat() if eff_trial_days > 0 else None,
        "due_today_minor": due_today_minor,
        "first_charge_minor": tax["total_minor"],
        "first_charge_at": first_charge_dt.isoformat(),
        "retry_schedule_hours": list(TRIAL_DUNNING_RETRY_OFFSETS_HOURS),
        "supported_card_brands": payment_methods_for_country(tax["country_code"]),
        "upi_enabled": tax["country_code"] in UPI_ENABLED_COUNTRIES,
        "trial_disclosure": trial_disclosure,
        "annual_discount_pct": round(ANNUAL_DISCOUNT_BPS / 100.0, 2) if cycle == "annual" else 0.0,
        "discount_minor": discount_minor,
        "gross_subtotal_minor": gross_minor,
        "subtotal_minor": tax["subtotal_minor"],
        "country_code": tax["country_code"],
        "country_name": tax["country_name"],
        "billing_country_code": tax["country_code"],
        "detected_country_code": det_cc,
        "detected_country_name": det_profile.country_name,
        "geo_source": geo_source,
        "geo_detected": geo_detected,
        "pricing_country_code": pricing_cc,
        "price_floor_applied": price_floor_applied,
        "geo_mismatch": geo_mismatch,
        "geo_price_protection_mode": geo_price_protection_mode,
        "geo_price_note": geo_price_note,
        "currency": tax["currency"],
        "minor_unit_exponent": tax["minor_unit_exponent"],
        "tax_name": tax["tax_name"],
        "effective_tax_rate_bps": tax["effective_tax_rate_bps"],
        "effective_tax_rate_pct": tax["effective_tax_rate_pct"],
        "tax_amount_minor": tax["tax_amount_minor"],
        "total_minor": tax["total_minor"],
        "reverse_charge_applied": tax["reverse_charge_applied"],
        "tax_note": tax["tax_note"],
        "tax_disclaimer": tax["disclaimer"],
        "fx_source": snap.source,
        "fx_is_live": snap.is_live,
        "fx_stale": snap.stale,
        "fx_rate_used": fx_rate_used,
        "fx_updated_at": snap.updated_at,
        "fx_disclaimer": FX_DISCLAIMER,
        "geo_disclaimer": GEO_DISCLAIMER,
    }


def build_public_catalog(
    *,
    country_code: str,
    payments_enabled: bool,
    detected_country_code: Optional[str] = None,
    geo_source: str = "fallback_default",
    geo_detected: bool = False,
    geo_price_protection_mode: str = "highest_of_geo_and_billing",
    regional_overrides: Optional[Dict[str, Dict[str, int]]] = None,
    trial_eligible: bool = True,
    card_brand: Optional[str] = None,
    fx_snapshot: Optional[FxSnapshot] = None,
) -> Dict[str, Any]:
    snap = fx_snapshot or get_effective_fx_snapshot(FX_RATES_FROM_USD)
    norm_cc = (country_code or "US").strip().upper()
    if norm_cc not in COUNTRY_TAX_PROFILES:
        norm_cc = "US"
    profile = get_country_tax_profile(norm_cc)

    det_cc = (
        detected_country_code.strip().upper()
        if (detected_country_code and detected_country_code.strip().upper() in COUNTRY_TAX_PROFILES)
        else norm_cc
    )
    det_profile = get_country_tax_profile(det_cc)
    any_floor_applied = False
    pricing_country = norm_cc

    fx_rate_used = snap.rates.get(profile.currency, FX_RATES_FROM_USD.get(profile.currency, "1.00"))
    plans_out: List[Dict[str, Any]] = []
    for tier_id, meta in PLAN_CATALOG.items():
        unit_minor, plan_pricing_cc, floored, _ = resolve_unit_price_with_geo_floor(
            tier_id,
            norm_cc,
            detected_country_code=det_cc,
            geo_detected=geo_detected,
            regional_overrides=regional_overrides,
            fx_rates=snap.rates,
        )
        if floored:
            any_floor_applied = True
            pricing_country = plan_pricing_cc
        plans_out.append(
            {
                "id": tier_id,
                "name": meta["name"],
                "billing_model": meta["billing_model"],
                "trial_days": TRIAL_DAYS,
                "min_seats": PLAN_MIN_SEATS[tier_id],
                "max_seats": PLAN_MAX_SEATS[tier_id],
                "included_members_per_sub": PLAN_INCLUDED_MEMBERS[tier_id],
                "total_users_per_sub": PLAN_TOTAL_USERS_PER_SUB[tier_id],
                "unit_monthly_minor": unit_minor,
                "pricing_country_code": plan_pricing_cc,
                "price_floor_applied": floored,
                "annual_discount_pct": round(ANNUAL_DISCOUNT_BPS / 100.0, 2),
                "currency": profile.currency,
                "minor_unit_exponent": profile.minor_unit_exponent,
                "per_re_review_fee": meta["per_re_review_fee"],
                "per_file_fee": meta["per_file_fee"],
                "self_hosted_vpc": meta["self_hosted_vpc"],
                "features": meta["features"],
                "recommended": tier_id == "business",
            }
        )

    countries = [
        p.to_dict() for p in sorted(COUNTRY_TAX_PROFILES.values(), key=lambda x: x.country_name)
    ]
    return {
        "active_country": profile.to_dict(),
        "detected_country": {
            "country_code": det_profile.country_code,
            "country_name": det_profile.country_name,
            "currency": det_profile.currency,
            "source": geo_source,
            "detected": geo_detected,
        },
        "pricing_country_code": pricing_country,
        "price_floor_applied": any_floor_applied,
        "geo_mismatch": bool(geo_detected and det_cc != norm_cc),
        "geo_price_protection_mode": geo_price_protection_mode,
        "countries": countries,
        "plans": plans_out,
        "free_tier_available": False,
        "trial_days": TRIAL_DAYS,
        "card_required_for_trial": True,
        "supported_card_brands": payment_methods_for_country(norm_cc),
        "upi_enabled": norm_cc in UPI_ENABLED_COUNTRIES,
        "platforms": list(PLATFORM_CATALOG.values()),
        "features": FEATURE_PILLARS,
        "payments_enabled": payments_enabled,
        "checkout_mode": (
            "stripe_hosted_trial_checkout" if payments_enabled else "tokenized_trial_request"
        ),
        "fx_source": snap.source,
        "fx_is_live": snap.is_live,
        "fx_stale": snap.stale,
        "fx_rate_used": fx_rate_used,
        "fx_updated_at": snap.updated_at,
        "fx_disclaimer": FX_DISCLAIMER,
        "geo_disclaimer": GEO_DISCLAIMER,
    }
