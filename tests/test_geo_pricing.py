"""Tests for Branch 66: server-side geo detection, footer region preview & anti-arbitrage pricing."""

import httpx
import pytest
from starlette.requests import Request

from app.admin.alerts import get_alert_engine
from app.admin.catalog import (
    build_public_quote,
    parse_regional_pricing_overrides,
    resolve_unit_price_with_geo_floor,
)
from app.admin.geo import (
    INTERNAL_GEO_COUNTRY_HEADER,
    INTERNAL_GEO_SOURCE_HEADER,
    detect_geo_country,
    resolve_internal_geo,
)
from app.admin.monitor import get_performance_monitor
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import USER_CSRF_HEADER, get_customer_auth_store
from app.core.config import get_settings
from app.main import app
from app.microservices import ServiceClient, ServiceRegistry
from services.billing_tax.main import create_app as create_billing_app
from services.gateway.main import _extract_safe_forward_headers
from services.public_site.main import create_app as create_public_site_app


def _make_request(headers: dict) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/public/catalog",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
    }
    return Request(scope)


def test_geo_detection_fail_closed_and_header_priority():
    # Fail closed: spoofed edge headers MUST be ignored when trust_geo_headers=False
    spoofed = detect_geo_country({"CF-IPCountry": "IN"}, trust_geo_headers=False)
    assert spoofed.country_code == "US" and spoofed.detected is False
    assert spoofed.source == "fallback_default"

    # Priority: X-Client-Geo-Country wins over CF-IPCountry
    r = detect_geo_country(
        {"CF-IPCountry": "IN", "X-Client-Geo-Country": "DE"},
        trust_geo_headers=True,
    )
    assert (
        r.country_code == "DE"
        and r.detected is True
        and r.edge_header_name == "x-client-geo-country"
    )

    # Sentinels and invalid codes fall back cleanly
    for bad in ("XX", "T1", "ZZ", "A1", "A2", "USA", "12", ""):
        res = detect_geo_country(
            {"CF-IPCountry": bad},
            trust_geo_headers=True,
            default_country="GB",
        )
        assert res.country_code == "GB" and res.detected is False

    # Internal header resolution for billing-tax
    internal = resolve_internal_geo(
        {INTERNAL_GEO_COUNTRY_HEADER: "JP", INTERNAL_GEO_SOURCE_HEADER: "edge_header"},
        trust_geo_headers=False,
    )
    assert internal.country_code == "JP" and internal.detected is True


def test_regional_overrides_parser_and_anti_arbitrage_math():
    assert parse_regional_pricing_overrides(None) == {}
    assert parse_regional_pricing_overrides("not-json") == {}
    assert parse_regional_pricing_overrides("[]") == {}
    parsed = parse_regional_pricing_overrides(
        '{"in": {"individual": 900, "bad_plan": 100, "business": true}, '
        '"ZZ": {"individual": 100}, "US": {"individual": -5}}'
    )
    assert parsed == {"IN": {"individual": 900}}

    overrides = {"IN": {"individual": 900}, "US": {"individual": 1900}}
    # Legitimate IN user pays INR 756.00 ($9 * 84)
    minor_in, cc_in, floored_in, mm_in = resolve_unit_price_with_geo_floor(
        "individual",
        "IN",
        detected_country_code="IN",
        geo_detected=True,
        regional_overrides=overrides,
    )
    assert (minor_in, cc_in, floored_in, mm_in) == (75600, "IN", False, False)

    # US user trying to select IN gets floored to US price ($19 * 84 = INR 1,596.00)!
    minor_bypass, cc_bypass, floored_bypass, mm_bypass = resolve_unit_price_with_geo_floor(
        "individual",
        "IN",
        detected_country_code="US",
        geo_detected=True,
        regional_overrides=overrides,
    )
    assert (minor_bypass, cc_bypass, floored_bypass, mm_bypass) == (159600, "US", True, True)

    # Tax is ALWAYS calculated for selected checkout country (IN = 18% GST)
    q = build_public_quote(
        plan_tier="individual",
        country_code="IN",
        seats=1,
        billing_cycle="monthly",
        seller_country_code="US",
        detected_country_code="US",
        geo_source="edge_header",
        geo_detected=True,
        regional_overrides=overrides,
    )
    assert q["unit_monthly_minor"] == 159600
    assert q["price_floor_applied"] is True
    assert q["pricing_country_code"] == "US"
    assert q["billing_country_code"] == "IN"
    assert q["tax_name"] == "GST"
    assert q["effective_tax_rate_bps"] == 1800
    assert "prevent regional price bypass" in q["geo_price_note"]

    # IN user selecting US pays US price + US tax (no downgrade)
    q_up = build_public_quote(
        plan_tier="individual",
        country_code="US",
        seats=1,
        billing_cycle="monthly",
        seller_country_code="US",
        detected_country_code="IN",
        geo_source="edge_header",
        geo_detected=True,
        regional_overrides=overrides,
    )
    assert q_up["unit_monthly_minor"] == 1900
    assert q_up["price_floor_applied"] is False
    assert q_up["geo_mismatch"] is True
    assert q_up["tax_name"] == "Sales Tax"


def test_gateway_strips_internal_geo_headers_and_untrusted_edge_headers():
    settings = get_settings()
    orig_trust = settings.trust_geo_headers
    try:
        req = _make_request(
            {
                "X-Detected-Geo-Country": "IN",
                "X-Detected-Geo-Source": "edge_header",
                "CF-IPCountry": "IN",
                "Content-Type": "application/json",
            }
        )
        settings.trust_geo_headers = False
        fwd_off = _extract_safe_forward_headers(req)
        assert "x-detected-geo-country" not in fwd_off
        assert "x-detected-geo-source" not in fwd_off
        assert "cf-ipcountry" not in fwd_off

        settings.trust_geo_headers = True
        fwd_on = _extract_safe_forward_headers(req)
        assert "x-detected-geo-country" not in fwd_on
        assert "x-detected-geo-source" not in fwd_on
        assert fwd_on.get("cf-ipcountry") == "IN"
    finally:
        settings.trust_geo_headers = orig_trust


@pytest.mark.asyncio
async def test_geo_anti_arbitrage_end_to_end_monolith_and_strict_mode(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    get_performance_monitor().reset()
    get_alert_engine().reset()
    get_customer_auth_store().reset_all()

    settings = get_settings()
    orig_trust = settings.trust_geo_headers
    orig_mode = settings.geo_price_protection_mode
    orig_overrides = settings.regional_pricing_overrides_json
    orig_default = settings.default_geo_country
    try:
        settings.trust_geo_headers = True
        settings.default_geo_country = "US"
        settings.geo_price_protection_mode = "highest_of_geo_and_billing"
        settings.regional_pricing_overrides_json = (
            '{"IN": {"individual": 900}, "US": {"individual": 1900}}'
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as client:
            # 1) /api/v1/public/geo detects US from trusted edge header
            r_geo = await client.get("/api/v1/public/geo", headers={"CF-IPCountry": "US"})
            assert r_geo.status_code == 200
            assert r_geo.json()["country_code"] == "US" and r_geo.json()["detected"] is True
            assert r_geo.headers.get("cache-control") == "no-store"

            # 2) Catalog without ?country= auto-detects IN and sets Vary header
            r_cat_auto = await client.get("/api/v1/public/catalog", headers={"CF-IPCountry": "IN"})
            assert r_cat_auto.status_code == 200
            assert r_cat_auto.json()["active_country"]["country_code"] == "IN"
            auto_team = next(p for p in r_cat_auto.json()["plans"] if p["id"] == "individual")
            assert auto_team["unit_monthly_minor"] == 75600
            assert "CF-IPCountry" in r_cat_auto.headers.get("vary", "")
            assert "private" in r_cat_auto.headers.get("cache-control", "")

            # 3) US user previewing IN footer country STILL sees US price floor!
            r_cat_us_in = await client.get(
                "/api/v1/public/catalog?country=IN", headers={"CF-IPCountry": "US"}
            )
            assert r_cat_us_in.status_code == 200
            assert r_cat_us_in.json()["price_floor_applied"] is True
            assert r_cat_us_in.json()["pricing_country_code"] == "US"
            team_plan = next(p for p in r_cat_us_in.json()["plans"] if p["id"] == "individual")
            assert team_plan["unit_monthly_minor"] == 159600

            # 4) Register & attempt checkout bypass (geo=US, billing=IN)
            r_reg = await client.post(
                "/api/v1/public/auth/register",
                json={
                    "display_name": "Geo Tester",
                    "email": "geo@example.com",
                    "password": "Geo!Password123",
                    "accepted_terms": True,
                },
            )
            csrf = r_reg.json()["csrf_token"]
            payload = {
                "org_id": "geo-bypass-org",
                "org_name": "Geo Bypass Org",
                "contact_email": "geo@example.com",
                "plan_tier": "individual",
                "country_code": "IN",
                "seats": 1,
                "billing_cycle": "monthly",
                "accepted_terms": True,
                "card_brand": "visa",
                "accepted_trial_terms": True,
            }
            r_sub = await client.post(
                "/api/v1/public/subscribe",
                json=payload,
                headers={USER_CSRF_HEADER: csrf, "CF-IPCountry": "US"},
            )
            assert r_sub.status_code == 201
            body = r_sub.json()
            assert body["price_floor_applied"] is True
            assert body["pricing_country_code"] == "US"
            assert body["billing_country_code"] == "IN"
            assert body["subtotal_minor"] == 159600
            assert body["tax_name"] == "GST"
            assert body["tax_rate_pct"] == 18.0

            # 5) Strict mode rejects geo mismatch with 403 and logs audit event
            settings.geo_price_protection_mode = "strict_match"
            r_blk = await client.post(
                "/api/v1/public/subscribe",
                json=dict(payload, org_id="geo-strict-org"),
                headers={USER_CSRF_HEADER: csrf, "CF-IPCountry": "US"},
            )
            assert r_blk.status_code == 403
            audits = get_admin_store().list_audit_logs(limit=20)
            assert any(a.action == "website_geo_mismatch_blocked" for a in audits)
            assert any("floor=True" in a.target for a in audits)
    finally:
        settings.trust_geo_headers = orig_trust
        settings.geo_price_protection_mode = orig_mode
        settings.regional_pricing_overrides_json = orig_overrides
        settings.default_geo_country = orig_default
        get_performance_monitor().reset()
        get_alert_engine().reset()
        get_customer_auth_store().reset_all()


@pytest.mark.asyncio
async def test_geo_propagation_across_public_site_and_billing_microservices():
    settings = get_settings()
    orig_trust = settings.trust_geo_headers
    orig_overrides = settings.regional_pricing_overrides_json
    orig_mode = settings.geo_price_protection_mode
    try:
        settings.trust_geo_headers = True
        settings.geo_price_protection_mode = "highest_of_geo_and_billing"
        settings.regional_pricing_overrides_json = (
            '{"IN": {"individual": 900}, "US": {"individual": 1900}}'
        )
        mem_store = AdminOperationsStore()
        billing_app = create_billing_app(store=mem_store)
        reg = ServiceRegistry()
        reg.register(
            ServiceClient(
                "billing-tax",
                "http://billing-tax.internal",
                transport=httpx.ASGITransport(app=billing_app),
            )
        )
        site_app = create_public_site_app(registry=reg)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=site_app), base_url="http://public-site.local"
        ) as sc:
            r_q = await sc.post(
                "/api/v1/public/quote",
                json={"plan_tier": "individual", "country_code": "IN", "seats": 1},
                headers={"CF-IPCountry": "US"},
            )
            assert r_q.status_code == 200
            q = r_q.json()
            assert q["price_floor_applied"] is True
            assert q["pricing_country_code"] == "US"
            assert q["billing_country_code"] == "IN"
            assert q["subtotal_minor"] == 159600
            assert q["tax_name"] == "GST"
    finally:
        settings.trust_geo_headers = orig_trust
        settings.regional_pricing_overrides_json = orig_overrides
        settings.geo_price_protection_mode = orig_mode
