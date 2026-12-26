"""Tests for Branch 58: Country-based ISO 4217 currency & indicative indirect tax engine."""

import hashlib
import hmac
import json
import time

import httpx
import pytest
from pydantic import SecretStr

from app.admin.models import PaymentCreateRequest, PaymentStatus, SubscriptionCreateRequest
from app.admin.store import AdminOperationsStore
from app.admin.tax import (
    calculate_tax,
    get_country_tax_profile,
    list_country_tax_profiles,
    resolve_country_for_webhook,
)
from app.core.config import get_settings
from app.main import app


def test_country_tax_profiles_and_exact_decimal_calculations():
    profiles = list_country_tax_profiles()
    codes = {p["country_code"] for p in profiles}
    assert {"IN", "US", "GB", "DE", "CA", "AU", "SG", "JP", "AE", "BR"}.issubset(codes)

    # India: INR, 18% GST on ₹10,000.00 (1_000_000 paise) -> ₹1,800.00 tax -> ₹11,800.00 total
    in_tax = calculate_tax(subtotal_minor=1_000_000, country_code="in", seller_country_code="IN")
    assert in_tax["currency"] == "INR"
    assert in_tax["tax_name"] == "GST"
    assert in_tax["tax_amount_minor"] == 180_000
    assert in_tax["total_minor"] == 1_180_000
    assert in_tax["reverse_charge_applied"] is False

    # Domestic B2B (IN -> IN with GSTIN) still charges domestic 18% GST
    in_b2b = calculate_tax(
        subtotal_minor=100_000,
        country_code="IN",
        seller_country_code="IN",
        customer_tax_id="27AABCU9603R1ZM",
        is_b2b=True,
    )
    assert in_b2b["effective_tax_rate_bps"] == 1800
    assert in_b2b["reverse_charge_applied"] is False

    # Cross-border B2B (DE buyer with VAT ID, US seller) triggers reverse charge (0%)
    de_rc = calculate_tax(
        subtotal_minor=50_000,
        country_code="DE",
        seller_country_code="US",
        customer_tax_id="DE123456789",
        is_b2b=True,
    )
    assert de_rc["currency"] == "EUR"
    assert de_rc["effective_tax_rate_bps"] == 0
    assert de_rc["tax_amount_minor"] == 0
    assert de_rc["reverse_charge_applied"] is True

    # Japan: zero-decimal JPY with ROUND_HALF_UP rounding (1005 * 10% = 100.5 -> 101)
    jp_tax = calculate_tax(subtotal_minor=1005, country_code="JP", seller_country_code="US")
    assert jp_tax["currency"] == "JPY"
    assert jp_tax["minor_unit_exponent"] == 0
    assert jp_tax["tax_amount_minor"] == 101
    assert jp_tax["total_minor"] == 1106

    # US: state-dependent 0% default, admin override 8.25% (825 bps)
    us_def = calculate_tax(subtotal_minor=10_000, country_code="US")
    assert us_def["tax_amount_minor"] == 0
    us_ov = calculate_tax(subtotal_minor=10_000, country_code="US", tax_rate_override_bps=825)
    assert us_ov["tax_amount_minor"] == 825
    assert us_ov["tax_override_applied"] is True

    # Canada: 5% federal GST baseline + 13% ON HST override
    ca_def = calculate_tax(subtotal_minor=20_000, country_code="CA")
    assert ca_def["currency"] == "CAD" and ca_def["tax_amount_minor"] == 1000
    ca_on = calculate_tax(subtotal_minor=20_000, country_code="CA", tax_rate_override_bps=1300)
    assert ca_on["tax_amount_minor"] == 2600

    # Validation guards: unsupported country, negative subtotal, bad override, PAN in tax ID
    with pytest.raises(ValueError, match="Unsupported country"):
        get_country_tax_profile("ZZ")
    with pytest.raises(ValueError, match="non-negative"):
        calculate_tax(subtotal_minor=-1, country_code="US")
    with pytest.raises(ValueError, match="0 and 5000"):
        calculate_tax(subtotal_minor=100, country_code="US", tax_rate_override_bps=6000)
    with pytest.raises(ValueError, match="Raw card numbers"):
        calculate_tax(subtotal_minor=100, country_code="IN", customer_tax_id="4111 1111 1111 1111")
    with pytest.raises(ValueError, match="invalid characters"):
        calculate_tax(subtotal_minor=100, country_code="IN", customer_tax_id="BAD<SCRIPT>")

    assert resolve_country_for_webhook("fr", "EUR", "US") == "FR"
    assert resolve_country_for_webhook(None, "INR", "US") == "IN"
    assert resolve_country_for_webhook("ZZ", "XYZ", "GB") == "GB"


def test_models_reject_currency_country_mismatch_and_store_multi_currency_separately():
    with pytest.raises(ValueError, match="does not match country"):
        SubscriptionCreateRequest(
            org_id="org-bad",
            org_name="Mismatch Co",
            country_code="IN",
            currency="EUR",
            monthly_amount_cents=10000,
        )
    with pytest.raises(ValueError, match="does not match country"):
        PaymentCreateRequest(
            org_id="org-bad",
            country_code="JP",
            currency="USD",
            amount_cents=1000,
            status=PaymentStatus.SUCCEEDED,
        )

    store = AdminOperationsStore()
    in_sub = store.create_subscription(
        SubscriptionCreateRequest(
            org_id="org-in",
            org_name="Mumbai Tech",
            country_code="IN",
            monthly_amount_cents=1_000_000,
        ),
        seller_country_code="IN",
    )
    assert in_sub.currency == "INR"
    assert in_sub.tax_amount_minor == 180_000
    assert in_sub.total_with_tax_minor == 1_180_000

    us_sub = store.create_subscription(
        SubscriptionCreateRequest(
            org_id="org-us",
            org_name="Austin Dev",
            country_code="US",
            monthly_amount_cents=29_900,
            tax_rate_override_bps=825,
        ),
        seller_country_code="US",
    )
    assert us_sub.currency == "USD"
    assert us_sub.tax_amount_minor == 2_467
    assert us_sub.total_with_tax_minor == 32_367

    store.record_payment(
        PaymentCreateRequest(
            org_id="org-in",
            country_code="IN",
            amount_cents=1_000_000,
            status=PaymentStatus.SUCCEEDED,
        ),
        seller_country_code="IN",
    )
    store.record_payment(
        PaymentCreateRequest(
            org_id="org-stripe-de",
            country_code="DE",
            amount_cents=11_900,
            tax_inclusive=True,
            override_tax_amount_minor=1_900,
            status=PaymentStatus.SUCCEEDED,
        )
    )

    summary = store.billing_summary(default_currency="USD")
    assert summary["multi_currency"] is True
    by_cur = summary["totals_by_currency"]
    assert set(by_cur.keys()) == {"INR", "USD", "EUR"}
    assert by_cur["INR"]["mrr_subtotal_minor"] == 1_000_000
    assert by_cur["INR"]["mrr_tax_minor"] == 180_000
    assert by_cur["INR"]["collected_total_minor"] == 1_180_000
    assert by_cur["USD"]["mrr_total_minor"] == 32_367
    # Tax-inclusive DE invoice was NOT double-taxed
    assert by_cur["EUR"]["collected_subtotal_minor"] == 10_000
    assert by_cur["EUR"]["collected_tax_minor"] == 1_900
    assert by_cur["EUR"]["collected_total_minor"] == 11_900


@pytest.mark.asyncio
async def test_tax_endpoints_rbac_and_stripe_webhook_country_tax(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    eng = {"x-mock-user-id": "tax-e1", "x-mock-user-email": "e@company.local"}
    adm = {
        "x-mock-user-id": "tax-a1",
        "x-mock-user-email": "a@company.local",
        "x-mock-user-role": "admin",
    }

    settings = get_settings()
    orig_pe = settings.payments_enabled
    orig_sec = settings.stripe_webhook_secret
    orig_seller = settings.billing_seller_country
    try:
        settings.billing_seller_country = "US"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as c:
            assert (await c.get("/api/v1/admin/tax-profiles", headers=eng)).status_code == 403
            r_prof = await c.get("/api/v1/admin/tax-profiles", headers=adm)
            assert r_prof.status_code == 200
            assert r_prof.headers["cache-control"] == "no-store"
            assert any(p["country_code"] == "IN" for p in r_prof.json()["profiles"])

            assert (
                await c.post(
                    "/api/v1/admin/tax-quote",
                    json={"country_code": "IN", "subtotal_minor": 100_000},
                    headers=eng,
                )
            ).status_code == 403
            r_quote = await c.post(
                "/api/v1/admin/tax-quote",
                json={"country_code": "IN", "subtotal_minor": 100_000},
                headers=adm,
            )
            assert r_quote.status_code == 200
            assert r_quote.json()["currency"] == "INR"
            assert r_quote.json()["tax_amount_minor"] == 18_000

            # Currency mismatch rejected with 422
            r_bad = await c.post(
                "/api/v1/admin/subscriptions",
                json={
                    "org_id": "bad-cur-co",
                    "org_name": "Bad Currency",
                    "country_code": "IN",
                    "currency": "USD",
                    "monthly_amount_cents": 10_000,
                },
                headers=adm,
            )
            assert r_bad.status_code == 422

            # Stripe webhook with country address & tax-inclusive invoice does not double-tax
            settings.payments_enabled = True
            settings.stripe_webhook_secret = SecretStr("whsec_tax_test_999")
            payload = json.dumps(
                {
                    "id": "evt_tax_in_001",
                    "type": "invoice.payment_succeeded",
                    "data": {
                        "object": {
                            "id": "inv_in_001",
                            "customer": "cus_ind_1",
                            "amount_paid": 118_000,
                            "tax": 18_000,
                            "currency": "inr",
                            "customer_address": {"country": "IN"},
                        }
                    },
                }
            ).encode("utf-8")
            ts = int(time.time())
            sig = hmac.new(
                b"whsec_tax_test_999",
                f"{ts}.".encode("ascii") + payload,
                hashlib.sha256,
            ).hexdigest()
            r_wh = await c.post(
                "/api/v1/admin/webhooks/stripe",
                content=payload,
                headers={"stripe-signature": f"t={ts},v1={sig}"},
            )
            assert r_wh.status_code == 200 and r_wh.json()["status"] == "processed"
            pay_id = r_wh.json()["payment_id"]
            pays = (await c.get("/api/v1/admin/payments", headers=adm)).json()
            rec = next(p for p in pays if p["payment_id"] == pay_id)
            assert rec["country_code"] == "IN"
            assert rec["currency"] == "INR"
            assert rec["subtotal_minor"] == 100_000
            assert rec["tax_amount_minor"] == 18_000
            assert rec["total_minor"] == 118_000
    finally:
        settings.payments_enabled = orig_pe
        settings.stripe_webhook_secret = orig_sec
        settings.billing_seller_country = orig_seller
