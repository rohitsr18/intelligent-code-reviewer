"""Country-based ISO 4217 currency mapping and indicative indirect tax calculation engine.

Uses integer basis points and Decimal(ROUND_HALF_UP) arithmetic so tax calculations never drift
due to binary floating-point rounding. Always consult a qualified tax advisor or integrate a
certified tax engine (e.g., Stripe Tax / Avalara) for statutory tax filing obligations.
"""

import re
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Dict, List, Optional

_TAX_ID_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ./-]{1,31}$")
_RAW_PAN_RE = re.compile(r"(?:\d[ -]?){13,19}")

TAX_DISCLAIMER = (
    "Indicative calculation based on configured country tax table. Confirm nexus, exemptions, "
    "and statutory filing obligations with a qualified tax advisor or certified tax provider."
)


@dataclass(frozen=True)
class CountryTaxProfile:
    country_code: str
    country_name: str
    currency: str
    minor_unit_exponent: int  # 2 for USD/INR/EUR/GBP, 0 for JPY/KRW/VND
    tax_name: str
    tax_rate_bps: int  # 1800 == 18.00%
    rate_type: str  # standard_flat | state_dependent | zero_rated
    reverse_charge_supported: bool
    tax_id_label: str
    tax_note: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "country_code": self.country_code,
            "country_name": self.country_name,
            "currency": self.currency,
            "minor_unit_exponent": self.minor_unit_exponent,
            "tax_name": self.tax_name,
            "tax_rate_bps": self.tax_rate_bps,
            "tax_rate_pct": round(self.tax_rate_bps / 100.0, 2),
            "rate_type": self.rate_type,
            "reverse_charge_supported": self.reverse_charge_supported,
            "tax_id_label": self.tax_id_label,
            "tax_note": self.tax_note,
        }


# Representative ISO 3166-1 alpha-2 country tax profiles (indicative standard SaaS indirect taxes)
_PROFILE_LIST: List[CountryTaxProfile] = [
    CountryTaxProfile(
        "IN",
        "India",
        "INR",
        2,
        "GST",
        1800,
        "standard_flat",
        True,
        "GSTIN",
        "18% GST applies to domestic B2B/B2C SaaS; cross-border B2B reverse charge may apply with GSTIN.",
    ),
    CountryTaxProfile(
        "US",
        "United States",
        "USD",
        2,
        "Sales Tax",
        0,
        "state_dependent",
        False,
        "EIN / Resale Cert",
        "State and local SaaS sales tax varies by jurisdiction; enter an override rate % or use Stripe Tax.",
    ),
    CountryTaxProfile(
        "GB",
        "United Kingdom",
        "GBP",
        2,
        "VAT",
        2000,
        "standard_flat",
        True,
        "UK VAT ID",
        "20% standard UK VAT; B2B reverse charge may apply for cross-border VAT-registered buyers.",
    ),
    CountryTaxProfile(
        "DE",
        "Germany",
        "EUR",
        2,
        "VAT (MwSt)",
        1900,
        "standard_flat",
        True,
        "USt-IdNr.",
        "19% standard German VAT; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "FR",
        "France",
        "EUR",
        2,
        "VAT (TVA)",
        2000,
        "standard_flat",
        True,
        "Numéro TVA",
        "20% standard French TVA; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "NL",
        "Netherlands",
        "EUR",
        2,
        "VAT (BTW)",
        2100,
        "standard_flat",
        True,
        "BTW-nummer",
        "21% standard Dutch BTW; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "IE",
        "Ireland",
        "EUR",
        2,
        "VAT",
        2300,
        "standard_flat",
        True,
        "VAT Number",
        "23% standard Irish VAT; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "ES",
        "Spain",
        "EUR",
        2,
        "VAT (IVA)",
        2100,
        "standard_flat",
        True,
        "NIF-IVA",
        "21% standard Spanish IVA; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "IT",
        "Italy",
        "EUR",
        2,
        "VAT (IVA)",
        2200,
        "standard_flat",
        True,
        "Partita IVA",
        "22% standard Italian IVA; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "PL",
        "Poland",
        "PLN",
        2,
        "VAT",
        2300,
        "standard_flat",
        True,
        "NIP / EU VAT",
        "23% standard Polish VAT; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "SE",
        "Sweden",
        "SEK",
        2,
        "VAT (Moms)",
        2500,
        "standard_flat",
        True,
        "VAT Number",
        "25% standard Swedish Moms; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "DK",
        "Denmark",
        "DKK",
        2,
        "VAT (Moms)",
        2500,
        "standard_flat",
        True,
        "CVR / VAT ID",
        "25% standard Danish Moms; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "FI",
        "Finland",
        "EUR",
        2,
        "VAT (ALV)",
        2550,
        "standard_flat",
        True,
        "ALV-numero",
        "25.5% standard Finnish VAT; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "BE",
        "Belgium",
        "EUR",
        2,
        "VAT (TVA/BTW)",
        2100,
        "standard_flat",
        True,
        "VAT Number",
        "21% standard Belgian VAT; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "AT",
        "Austria",
        "EUR",
        2,
        "VAT (USt)",
        2000,
        "standard_flat",
        True,
        "UID-Nummer",
        "20% standard Austrian VAT; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "PT",
        "Portugal",
        "EUR",
        2,
        "VAT (IVA)",
        2300,
        "standard_flat",
        True,
        "NIF",
        "23% standard Portuguese IVA; B2B reverse charge applies for eligible cross-border VAT IDs.",
    ),
    CountryTaxProfile(
        "CH",
        "Switzerland",
        "CHF",
        2,
        "VAT (MWST)",
        810,
        "standard_flat",
        True,
        "UID / MWST",
        "8.1% standard Swiss VAT.",
    ),
    CountryTaxProfile(
        "NO",
        "Norway",
        "NOK",
        2,
        "VAT (MVA)",
        2500,
        "standard_flat",
        True,
        "MVA Number",
        "25% standard Norwegian MVA on digital services.",
    ),
    CountryTaxProfile(
        "CA",
        "Canada",
        "CAD",
        2,
        "GST/HST",
        500,
        "state_dependent",
        False,
        "BN / GST-HST",
        "5% federal GST baseline; set override rate % for HST/PST/QST provinces (e.g., ON 13%).",
    ),
    CountryTaxProfile(
        "AU",
        "Australia",
        "AUD",
        2,
        "GST",
        1000,
        "standard_flat",
        True,
        "ABN",
        "10% GST; B2B reverse charge may apply when an Australian buyer supplies a valid ABN.",
    ),
    CountryTaxProfile(
        "NZ",
        "New Zealand",
        "NZD",
        2,
        "GST",
        1500,
        "standard_flat",
        True,
        "NZ GST Number",
        "15% GST; B2B cross-border supply may be zero-rated/reverse-charged with GST registration.",
    ),
    CountryTaxProfile(
        "SG",
        "Singapore",
        "SGD",
        2,
        "GST",
        900,
        "standard_flat",
        True,
        "UEN / GST Reg",
        "9% Singapore GST; cross-border B2B reverse charge may apply for GST-registered entities.",
    ),
    CountryTaxProfile(
        "JP",
        "Japan",
        "JPY",
        0,
        "JCT",
        1000,
        "standard_flat",
        True,
        "T-Number",
        "10% Japanese Consumption Tax (zero-decimal JPY currency).",
    ),
    CountryTaxProfile(
        "KR",
        "South Korea",
        "KRW",
        0,
        "VAT",
        1000,
        "standard_flat",
        True,
        "BRN",
        "10% South Korean VAT (zero-decimal KRW currency).",
    ),
    CountryTaxProfile(
        "AE",
        "United Arab Emirates",
        "AED",
        2,
        "VAT",
        500,
        "standard_flat",
        True,
        "TRN",
        "5% UAE VAT; B2B reverse charge may apply for TRN-registered cross-border buyers.",
    ),
    CountryTaxProfile(
        "SA",
        "Saudi Arabia",
        "SAR",
        2,
        "VAT",
        1500,
        "standard_flat",
        True,
        "VAT TIN",
        "15% Saudi Arabia VAT.",
    ),
    CountryTaxProfile(
        "MY",
        "Malaysia",
        "MYR",
        2,
        "Service Tax (SToDS)",
        800,
        "standard_flat",
        False,
        "SST Reg No.",
        "8% Service Tax on Digital Services (verify current threshold and exemptions).",
    ),
    CountryTaxProfile(
        "ID",
        "Indonesia",
        "IDR",
        2,
        "VAT (PPN)",
        1100,
        "standard_flat",
        False,
        "NPWP",
        "11% standard PPN baseline on digital services (verify current statutory rate).",
    ),
    CountryTaxProfile(
        "PH",
        "Philippines",
        "PHP",
        2,
        "VAT",
        1200,
        "standard_flat",
        False,
        "TIN",
        "12% VAT on digital services (verify applicability/registration threshold).",
    ),
    CountryTaxProfile(
        "TH",
        "Thailand",
        "THB",
        2,
        "VAT",
        700,
        "standard_flat",
        False,
        "Tax ID",
        "7% VAT on electronic services.",
    ),
    CountryTaxProfile(
        "VN",
        "Vietnam",
        "VND",
        0,
        "VAT / FCT",
        1000,
        "state_dependent",
        False,
        "MST",
        "10% VAT baseline (zero-decimal VND); Foreign Contractor Tax (FCT) may apply.",
    ),
    CountryTaxProfile(
        "BR",
        "Brazil",
        "BRL",
        2,
        "ISS / PIS / COFINS",
        0,
        "state_dependent",
        False,
        "CNPJ",
        "Brazilian indirect taxes vary by municipality/regime; configure override rate %.",
    ),
    CountryTaxProfile(
        "MX",
        "Mexico",
        "MXN",
        2,
        "VAT (IVA)",
        1600,
        "standard_flat",
        False,
        "RFC",
        "16% standard Mexican IVA.",
    ),
    CountryTaxProfile(
        "ZA",
        "South Africa",
        "ZAR",
        2,
        "VAT",
        1500,
        "standard_flat",
        False,
        "VAT Reg No.",
        "15% standard South African VAT on electronic services.",
    ),
]

COUNTRY_TAX_PROFILES: Dict[str, CountryTaxProfile] = {p.country_code: p for p in _PROFILE_LIST}

CURRENCY_DEFAULT_COUNTRY: Dict[str, str] = {
    "USD": "US",
    "INR": "IN",
    "GBP": "GB",
    "EUR": "DE",
    "PLN": "PL",
    "SEK": "SE",
    "DKK": "DK",
    "CHF": "CH",
    "NOK": "NO",
    "CAD": "CA",
    "AUD": "AU",
    "NZD": "NZ",
    "SGD": "SG",
    "JPY": "JP",
    "KRW": "KR",
    "AED": "AE",
    "SAR": "SA",
    "MYR": "MY",
    "IDR": "ID",
    "PHP": "PH",
    "THB": "TH",
    "VND": "VN",
    "BRL": "BR",
    "MXN": "MX",
    "ZAR": "ZA",
}


def normalize_country_code(raw_code: str) -> str:
    code = (raw_code or "").strip().upper()
    if code not in COUNTRY_TAX_PROFILES:
        raise ValueError(
            f"Unsupported country code '{raw_code}'. Use a supported ISO 3166-1 alpha-2 code."
        )
    return code


def get_country_tax_profile(country_code: str) -> CountryTaxProfile:
    return COUNTRY_TAX_PROFILES[normalize_country_code(country_code)]


def list_country_tax_profiles() -> List[Dict[str, Any]]:
    return [p.to_dict() for p in sorted(_PROFILE_LIST, key=lambda x: x.country_name)]


def validate_tax_id(raw_tax_id: Optional[str]) -> Optional[str]:
    if raw_tax_id is None:
        return None
    cleaned = raw_tax_id.strip().upper()
    if not cleaned:
        return None
    if _RAW_PAN_RE.search(cleaned):
        raise ValueError("Raw card numbers (PAN) must never be entered in customer_tax_id.")
    if not _TAX_ID_SAFE_RE.fullmatch(cleaned):
        raise ValueError("customer_tax_id contains invalid characters or length (2-32 chars).")
    return cleaned


def resolve_country_for_webhook(
    country_hint: Optional[str], currency_hint: Optional[str], fallback_country: str
) -> str:
    if country_hint:
        cc = country_hint.strip().upper()
        if cc in COUNTRY_TAX_PROFILES:
            return cc
    if currency_hint:
        cur = currency_hint.strip().upper()
        if cur in CURRENCY_DEFAULT_COUNTRY:
            return CURRENCY_DEFAULT_COUNTRY[cur]
    fb = (fallback_country or "US").strip().upper()
    return fb if fb in COUNTRY_TAX_PROFILES else "US"


def calculate_tax(
    *,
    subtotal_minor: int,
    country_code: str,
    seller_country_code: str = "US",
    customer_tax_id: Optional[str] = None,
    is_b2b: bool = False,
    tax_rate_override_bps: Optional[int] = None,
) -> Dict[str, Any]:
    """Calculates tax in integer minor units using exact Decimal ROUND_HALF_UP arithmetic."""
    if subtotal_minor < 0:
        raise ValueError("subtotal_minor must be non-negative.")
    if tax_rate_override_bps is not None and not (0 <= tax_rate_override_bps <= 5000):
        raise ValueError("tax_rate_override_bps must be between 0 and 5000 (0%-50%).")

    profile = get_country_tax_profile(country_code)
    norm_seller = (seller_country_code or "US").strip().upper()
    clean_tax_id = validate_tax_id(customer_tax_id)
    has_tax_id = clean_tax_id is not None

    reverse_charge_applied = False
    tax_override_applied = False
    if tax_rate_override_bps is not None:
        effective_bps = int(tax_rate_override_bps)
        tax_override_applied = True
    elif (
        is_b2b
        and has_tax_id
        and profile.reverse_charge_supported
        and profile.country_code != norm_seller
    ):
        effective_bps = 0
        reverse_charge_applied = True
    else:
        effective_bps = profile.tax_rate_bps

    tax_decimal = (Decimal(subtotal_minor) * Decimal(effective_bps)) / Decimal(10_000)
    tax_amount_minor = int(tax_decimal.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    total_minor = subtotal_minor + tax_amount_minor

    return {
        "country_code": profile.country_code,
        "country_name": profile.country_name,
        "currency": profile.currency,
        "minor_unit_exponent": profile.minor_unit_exponent,
        "tax_name": profile.tax_name,
        "effective_tax_rate_bps": effective_bps,
        "effective_tax_rate_pct": round(effective_bps / 100.0, 2),
        "subtotal_minor": subtotal_minor,
        "tax_amount_minor": tax_amount_minor,
        "total_minor": total_minor,
        "reverse_charge_applied": reverse_charge_applied,
        "tax_id_provided": has_tax_id,
        "tax_override_applied": tax_override_applied,
        "tax_note": profile.tax_note,
        "disclaimer": TAX_DISCLAIMER,
    }
