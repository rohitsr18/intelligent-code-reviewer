"""Authoritative public website plan pricing, indicative FX conversion, and OS platform metadata.

All checkout quotes and subscriptions MUST compute amounts from this module on the server so
client-side payloads can never tamper with plan pricing, discounts, or tax rates.
"""

import json
import logging
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Dict, List, Optional, Tuple

from app.admin.geo import GEO_DISCLAIMER
from app.admin.tax import COUNTRY_TAX_PROFILES, calculate_tax, get_country_tax_profile
from app.core.pricing import PLAN_CATALOG

logger = logging.getLogger(__name__)

# Optional per-country USD-cent baseline overrides (e.g., PPP regional pricing).
# Leave empty for FX parity; configure via REGIONAL_PRICING_OVERRIDES_JSON in deployment.
REGIONAL_PRICE_USD_CENTS: Dict[str, Dict[str, int]] = {}

# Base monthly price per seat (in USD cents) — predictable flat billing with zero per-review fees
PLAN_BASE_PRICE_USD_CENTS: Dict[str, int] = {
    "community_byok": 0,
    "team_flat": 1900,  # $19.00 / seat / month baseline (minimum 1 seat)
    "enterprise_vpc": 4900,  # $49.00 / seat / month baseline (minimum 5 seats)
}

PLAN_MIN_SEATS: Dict[str, int] = {
    "community_byok": 1,
    "team_flat": 1,
    "enterprise_vpc": 5,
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
    "Local-currency plan prices use indicative baseline FX rates. "
    "Final statutory amounts, FX rates, and taxes are confirmed on your invoice or hosted checkout."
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
            "Pre-push Git Gatekeeper hook with local .env & secret redaction before leaving your Mac",
            "Zero-cost Tier-1 deterministic SAST, AI Slop, MCP & Blast-Radius checks in Terminal",
            "Full browser Review Studio + Admin Console at http://127.0.0.1:8080",
            "Self-hosted Docker Desktop / OrbStack VPC bundle ready",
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
            "Native PowerShell & Git Bash pre-push Gatekeeper with client-side secret redaction",
            "Works seamlessly in Windows Terminal, VS Code, and WSL2 enterprise devboxes",
            "Full browser Review Studio + Admin Console at http://127.0.0.1:8080",
            "Self-hosted Docker Desktop / WSL2 container bundle with strict hardening",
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
            "Unified policy & persistent Team Memory across Mac, Windows, and CI pipelines",
            "Single flat per-seat subscription — zero OS surcharge, zero per-review meters",
            "Native GitHub & GitLab PR review bot + Auto-Resolve Quiet Mode",
            "Role.ADMIN Operations Console tracking performance, taxes, and billing 24×7",
        ],
    },
}

FEATURE_PILLARS: List[Dict[str, Any]] = [
    {
        "group": "developers",
        "tag": "Anti-Echo-Chamber",
        "title": "Model-Inversion Review",
        "summary": (
            "Stop letting a coding agent rubber-stamp its own blind spots. Route Claude-written "
            "code to Gemini/GPT, or Gemini output to Claude/GPT, with one toggle."
        ),
    },
    {
        "group": "developers",
        "tag": "Zero Leak Before Push",
        "title": "Pre-Push Local Gatekeeper",
        "summary": (
            "Catch bugs locally before pushing. Automatically redact .env keys, tokens, and "
            "PROPRIETARY_BEGIN..END snippets on macOS or Windows before any LLM sees them."
        ),
    },
    {
        "group": "developers",
        "tag": "Near-Zero Token Cost",
        "title": "Tier-1 Engine + Compressed Context",
        "summary": (
            "Run deterministic AST, regex, SAST, and lint checks at zero token cost first, then "
            "send a compact AST-signature Review Packet instead of raw boilerplate."
        ),
    },
    {
        "group": "developers",
        "tag": "Zero Noise",
        "title": "Evidence Gate + Quiet Mode",
        "summary": (
            "Every comment must cite an exact line, hunk, or caller. Minor nitpicks bundle into "
            "a single collapsed digest and auto-resolve when follow-up commits fix them."
        ),
    },
    {
        "group": "enterprise",
        "tag": "Codebase Health",
        "title": "AI Slop & Hallucination Detector",
        "summary": (
            "Flag dead code, redundant abstractions, duplicated logic, deprecated or hallucinated "
            "APIs, and untested branches before agent-generated code hits production."
        ),
    },
    {
        "group": "enterprise",
        "tag": "Merge Governance",
        "title": "Blast-Radius Risk Scoring",
        "summary": (
            "Combine git churn hotspots with caller/import graphs to score PRs Low/Medium/High "
            "and route sensitive auth, billing, and API-gateway changes to senior reviewers."
        ),
    },
    {
        "group": "enterprise",
        "tag": "AI-Native Security",
        "title": "MCP & Agentic Security Scanner",
        "summary": (
            "Inspect Model Context Protocol servers and agentic workflows for prompt-injection "
            "vectors, overly permissive tool scopes, and auth/IAP bypass gaps."
        ),
    },
    {
        "group": "enterprise",
        "tag": "Compounding Memory",
        "title": "Team Memory & Postmortem Rules",
        "summary": (
            "Turn past incident postmortems and dismissed PR replies into persistent repo rules "
            "so Code Sarathi avoids repeating known outages and team-specific mistakes."
        ),
    },
    {
        "group": "architecture",
        "tag": "Fault-Isolated",
        "title": "9-Microservice Mesh + Circuit Breakers",
        "summary": (
            "Deploy as a monolith or 9 isolated Cloud Run services behind an IAP-protected "
            "gateway with Closed/Open/Half-Open breakers, strict deadlines, and OIDC auth."
        ),
    },
    {
        "group": "architecture",
        "tag": "Zero-Trust Ready",
        "title": "Self-Hosted VPC + GDPR Art. 15/17/20",
        "summary": (
            "Keep source code inside your VPC behind IAP or corporate API Gateway with non-root "
            "read-only containers, HMAC-pseudonymized analytics, and one-click erasure/export."
        ),
    },
    {
        "group": "architecture",
        "tag": "24×7 Operations",
        "title": "RBAC Admin Console & Multi-Country Tax",
        "summary": (
            "Track P50/P95/P99 latency, 5xx alerts, circuit breakers, subscriptions, and "
            "country-specific GST/VAT/Sales Tax billing in real time — Role.ADMIN protected."
        ),
    },
    {
        "group": "architecture",
        "tag": "One-Click Safety",
        "title": "Verified Auto-PR & Enterprise Adapters",
        "summary": (
            "Generate AST/JSON-verified fix patches and branch PRs, or train domain-specific "
            "Vertex AI adapters gated by evaluation thresholds with instant rollback."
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


def convert_usd_cents_to_local_minor(usd_cents: int, country_code: str) -> int:
    """Converts a USD-cent amount into the target country's ISO 4217 minor unit."""
    if usd_cents == 0:
        return 0
    profile = get_country_tax_profile(country_code)
    fx = Decimal(FX_RATES_FROM_USD.get(profile.currency, "1.00"))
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
) -> Tuple[int, str, bool, bool]:
    """Prevents regional price bypass by charging max(billing_country, detected_geo_country).

    Returns (unit_monthly_minor, pricing_country_code, price_floor_applied, geo_mismatch).
    """
    billing_cc = (billing_country_code or "US").strip().upper()
    billing_usd = compute_usd_baseline_cents(
        plan_tier, billing_cc, regional_overrides=regional_overrides
    )
    if not geo_detected or not detected_country_code:
        return (convert_usd_cents_to_local_minor(billing_usd, billing_cc), billing_cc, False, False)

    det_cc = detected_country_code.strip().upper()
    mismatch = det_cc != billing_cc
    det_usd = compute_usd_baseline_cents(plan_tier, det_cc, regional_overrides=regional_overrides)
    if mismatch and det_usd > billing_usd:
        return (convert_usd_cents_to_local_minor(det_usd, billing_cc), det_cc, True, True)
    return (convert_usd_cents_to_local_minor(billing_usd, billing_cc), billing_cc, False, mismatch)


def compute_unit_price_minor(
    plan_tier: str,
    country_code: str,
    *,
    regional_overrides: Optional[Dict[str, Dict[str, int]]] = None,
) -> int:
    """Converts USD baseline monthly unit price into the country's ISO 4217 minor unit."""
    usd_cents = compute_usd_baseline_cents(
        plan_tier, country_code, regional_overrides=regional_overrides
    )
    return convert_usd_cents_to_local_minor(usd_cents, country_code)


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

    min_seats = PLAN_MIN_SEATS[plan_tier]
    safe_seats = max(min_seats, min(int(seats), 100_000))
    unit_monthly_minor, pricing_cc, price_floor_applied, geo_mismatch = (
        resolve_unit_price_with_geo_floor(
            plan_tier,
            billing_cc,
            detected_country_code=det_cc,
            geo_detected=geo_detected,
            regional_overrides=regional_overrides,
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

    return {
        "plan_tier": plan_tier,
        "plan_name": PLAN_CATALOG[plan_tier]["name"],
        "platform": plat,
        "platform_name": PLATFORM_CATALOG[plat]["name"],
        "billing_cycle": cycle,
        "seats": safe_seats,
        "min_seats": min_seats,
        "unit_monthly_minor": unit_monthly_minor,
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
) -> Dict[str, Any]:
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

    plans_out: List[Dict[str, Any]] = []
    for tier_id, meta in PLAN_CATALOG.items():
        unit_minor, plan_pricing_cc, floored, _ = resolve_unit_price_with_geo_floor(
            tier_id,
            norm_cc,
            detected_country_code=det_cc,
            geo_detected=geo_detected,
            regional_overrides=regional_overrides,
        )
        if floored:
            any_floor_applied = True
            pricing_country = plan_pricing_cc
        plans_out.append(
            {
                "id": tier_id,
                "name": meta["name"],
                "billing_model": meta["billing_model"],
                "min_seats": PLAN_MIN_SEATS[tier_id],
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
                "recommended": tier_id == "team_flat",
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
        "platforms": list(PLATFORM_CATALOG.values()),
        "features": FEATURE_PILLARS,
        "payments_enabled": payments_enabled,
        "checkout_mode": (
            "stripe_hosted_pending" if payments_enabled else "manual_enterprise_invoice"
        ),
        "fx_disclaimer": FX_DISCLAIMER,
        "geo_disclaimer": GEO_DISCLAIMER,
    }
