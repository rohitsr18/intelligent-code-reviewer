"""Server-side geographical country detection for localized pricing & anti-arbitrage.

Security principles:
- Client-supplied query params, body fields, and browser locale/timezone hints are NEVER trusted
  as proof of geographical location.
- Edge geo headers (Cloud Armor / Cloud Load Balancer, Cloudflare, App Engine, CloudFront, Vercel)
  are ONLY trusted when `TRUST_GEO_HEADERS=true` — fail-closed otherwise so direct callers cannot
  spoof headers like `CF-IPCountry`.
- In gateway/microservices mode, `gateway` strips incoming `X-Detected-Geo-Country` and
  `X-Detected-Geo-Source` headers; only authenticated internal hops carry them to `billing-tax`.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from app.admin.tax import COUNTRY_TAX_PROFILES, get_country_tax_profile

INTERNAL_GEO_COUNTRY_HEADER = "X-Detected-Geo-Country"
INTERNAL_GEO_SOURCE_HEADER = "X-Detected-Geo-Source"

# Ordered priority of trusted edge-injected geo country headers (lowercased lookup keys).
TRUSTED_EDGE_GEO_HEADERS: Tuple[str, ...] = (
    "x-client-geo-country",
    "cf-ipcountry",
    "x-appengine-country",
    "cloudfront-viewer-country",
    "x-vercel-ip-country",
)

_ISO2_RE = re.compile(r"^[A-Z]{2}$")
_SENTINEL_CODES = frozenset({"XX", "ZZ", "T1", "A1", "A2"})

GEO_DISCLAIMER = (
    "Server-side location detection stops casual country switching and header tampering when "
    "edge geo headers are enabled behind a trusted proxy. For VPN resistance in live billing, "
    "confirm card BIN country and billing address via your payment processor (e.g., Stripe Tax)."
)


@dataclass(frozen=True)
class GeoDetectionResult:
    country_code: str
    country_name: str
    currency: str
    source: str  # "edge_header" | "internal_header" | "fallback_default"
    detected: bool
    edge_header_name: Optional[str] = None

    def to_dict(
        self, *, price_protection_mode: str = "highest_of_geo_and_billing"
    ) -> Dict[str, Any]:
        return {
            "country_code": self.country_code,
            "country_name": self.country_name,
            "currency": self.currency,
            "source": self.source,
            "detected": self.detected,
            "price_protection_mode": price_protection_mode,
            "disclaimer": GEO_DISCLAIMER,
        }


def _safe_profile_code(raw: Optional[str], fallback: str) -> str:
    cand = (raw or "").strip().upper()
    if cand in COUNTRY_TAX_PROFILES:
        return cand
    fb = (fallback or "US").strip().upper()
    return fb if fb in COUNTRY_TAX_PROFILES else "US"


def _parse_edge_country_code(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cand = raw.strip().upper()
    if cand in _SENTINEL_CODES or not _ISO2_RE.fullmatch(cand):
        return None
    if cand not in COUNTRY_TAX_PROFILES:
        return None
    return cand


def _get_header_ci(headers: Mapping[str, str], target_lower: str) -> Optional[str]:
    for key, val in headers.items():
        if key.lower() == target_lower:
            return val
    return None


def detect_geo_country(
    headers: Mapping[str, str],
    *,
    trust_geo_headers: bool,
    default_country: str = "US",
) -> GeoDetectionResult:
    """Detects ISO 3166-1 alpha-2 country from trusted edge headers, failing closed to default."""
    fallback = _safe_profile_code(default_country, "US")
    if trust_geo_headers:
        for hdr in TRUSTED_EDGE_GEO_HEADERS:
            parsed = _parse_edge_country_code(_get_header_ci(headers, hdr))
            if parsed is not None:
                profile = get_country_tax_profile(parsed)
                return GeoDetectionResult(
                    country_code=profile.country_code,
                    country_name=profile.country_name,
                    currency=profile.currency,
                    source="edge_header",
                    detected=True,
                    edge_header_name=hdr,
                )
    profile = get_country_tax_profile(fallback)
    return GeoDetectionResult(
        country_code=profile.country_code,
        country_name=profile.country_name,
        currency=profile.currency,
        source="fallback_default",
        detected=False,
        edge_header_name=None,
    )


def resolve_internal_geo(
    headers: Mapping[str, str],
    *,
    trust_geo_headers: bool,
    default_country: str = "US",
) -> GeoDetectionResult:
    """Reads authenticated internal geo headers forwarded from `public-site` to `billing-tax`."""
    internal_cc = _parse_edge_country_code(
        _get_header_ci(headers, INTERNAL_GEO_COUNTRY_HEADER.lower())
    )
    internal_src = (
        (_get_header_ci(headers, INTERNAL_GEO_SOURCE_HEADER.lower()) or "").strip().lower()
    )
    if internal_cc is not None and internal_src in ("edge_header", "fallback_default"):
        profile = get_country_tax_profile(internal_cc)
        return GeoDetectionResult(
            country_code=profile.country_code,
            country_name=profile.country_name,
            currency=profile.currency,
            source=internal_src,
            detected=(internal_src == "edge_header"),
        )
    return detect_geo_country(
        headers,
        trust_geo_headers=trust_geo_headers,
        default_country=default_country,
    )
