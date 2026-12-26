"""Tests for live USD FX converter (SSRF-safe allowlists, validation, fallbacks, TTL cache)."""

from app.admin.catalog import FX_RATES_FROM_USD, build_public_catalog, build_public_quote
from app.admin.fx import get_effective_fx_snapshot, reset_fx_cache


def test_live_fx_primary_validation_and_exact_conversion():
    reset_fx_cache()
    calls = []

    def fake_fetcher(url: str):
        calls.append(url)
        if "open.er-api.com" in url:
            return {
                "result": "success",
                "time_last_update_utc": "Sat, 26 Dec 2026 00:00:01 +0000",
                "rates": {
                    "INR": 86.50,
                    "EUR": 0.90,
                    "GBP": 0.78,
                    "JPY": 156.25,
                    "CAD": 1.40,
                    "AUD": 1.55,
                    # Invalid entries must be ignored strictly
                    "BAD": 12.34,
                    "SGD": -5.0,
                    "CHF": True,
                    "KRW": float("inf"),
                    "BRL": "not-a-number",
                },
            }
        return None

    snap = get_effective_fx_snapshot(FX_RATES_FROM_USD, force_refresh=True, fetcher=fake_fetcher)
    assert snap.is_live is True
    assert snap.stale is False
    assert snap.source == "live_open_er_api"
    assert snap.rates["INR"] == "86.5"
    assert snap.rates["JPY"] == "156.25"
    assert snap.rates["SGD"] == FX_RATES_FROM_USD["SGD"]  # invalid rejected -> baseline preserved
    assert snap.rates["CHF"] == FX_RATES_FROM_USD["CHF"]
    assert snap.rates["KRW"] == FX_RATES_FROM_USD["KRW"]
    assert "BAD" not in snap.rates

    cat = build_public_catalog(country_code="IN", payments_enabled=False, fx_snapshot=snap)
    ind = next(p for p in cat["plans"] if p["id"] == "individual")
    biz = next(p for p in cat["plans"] if p["id"] == "business")
    # $24 * 86.50 = INR 2,076.00 (207600 paise); $160 * 86.50 = INR 13,840.00 (1384000 paise)
    assert ind["unit_monthly_minor"] == 207600
    assert biz["unit_monthly_minor"] == 1384000
    assert cat["fx_is_live"] is True
    assert cat["fx_rate_used"] == "86.5"

    # Zero-decimal JPY rounding: $24 * 156.25 = JPY 3750
    q_jp = build_public_quote(
        plan_tier="individual",
        country_code="JP",
        seats=1,
        billing_cycle="monthly",
        fx_snapshot=snap,
    )
    assert q_jp["unit_monthly_minor"] == 3750
    assert q_jp["currency"] == "JPY"
    assert q_jp["fx_source"] == "live_open_er_api"

    # Cache hit avoids refetching
    snap2 = get_effective_fx_snapshot(FX_RATES_FROM_USD, fetcher=fake_fetcher)
    assert snap2 == snap and len(calls) == 1
    reset_fx_cache()


def test_live_fx_secondary_fallback_stale_cache_and_baseline_fallback():
    reset_fx_cache()

    def only_frankfurter(url: str):
        if "api.frankfurter.dev/v1/latest" in url:
            return {
                "date": "2026-12-26",
                "rates": {
                    "INR": 87.25,
                    "EUR": 0.91,
                    "GBP": 0.77,
                    "JPY": 154.0,
                    "CAD": 1.38,
                },
            }
        return None

    snap = get_effective_fx_snapshot(
        FX_RATES_FROM_USD, force_refresh=True, fetcher=only_frankfurter
    )
    assert snap.is_live is True
    assert snap.source == "live_frankfurter"
    assert snap.rates["INR"] == "87.25"

    # Both fail -> serves stale last-known-good live snapshot rather than dropping to static
    stale = get_effective_fx_snapshot(
        FX_RATES_FROM_USD, force_refresh=True, fetcher=lambda _url: None
    )
    assert stale.is_live is True and stale.stale is True and stale.rates["INR"] == "87.25"

    # Cold start with both failing -> falls back cleanly to static baseline rates
    reset_fx_cache()
    base = get_effective_fx_snapshot(
        FX_RATES_FROM_USD, force_refresh=True, fetcher=lambda _url: None
    )
    assert base.is_live is False and base.stale is False and base.source == "baseline_fallback"
    assert base.rates["INR"] == FX_RATES_FROM_USD["INR"]
    reset_fx_cache()
