import { useEffect, useRef, useState } from "react";
import { apiRequest } from "../shared/api.js";
import { copyToClipboard, fmtMoney, makeIdemKey } from "../shared/format.js";
import { CardBrandLogo } from "./CardBrandLogo.jsx";

const DEFAULT_CARDS = [
  { id: "visa", label: "Visa", kind: "card" },
  { id: "mastercard", label: "Mastercard", kind: "card" },
  { id: "amex", label: "American Express", kind: "card" },
  { id: "jcb", label: "JCB", kind: "card" },
  { id: "diners", label: "Diners Club", kind: "card" },
];

const UPI_COUNTRY_CODES = new Set([
  "IN", "SG", "AE", "FR", "BT", "NP", "MU", "LK", "QA", "KH", "GR", "MV",
]);

const REGIONAL_UPI_METHODS = [
  { id: "rupay", label: "RuPay", kind: "card" },
  { id: "upi", label: "UPI", kind: "upi" },
];

export default function CheckoutModal({
  open,
  plan,
  user,
  entitlement,
  countries = [],
  cardBrands = [],
  defaultCountry,
  defaultCycle,
  paymentsEnabled,
  onClose,
  onOpenAccount,
  onSubscribed,
}) {
  const orgIdInputRef = useRef(null);
  const emailInputRef = useRef(null);
  const isBusiness = plan?.id === "business";
  const [orgId, setOrgId] = useState("");
  const [orgName, setOrgName] = useState("");
  const [email, setEmail] = useState(user?.email || "");
  const [country, setCountry] = useState(defaultCountry);
  const [cycle, setCycle] = useState(defaultCycle);
  const [seats, setSeats] = useState(plan?.min_seats || 1);
  const [taxId, setTaxId] = useState("");
  const [isB2b, setIsB2b] = useState(false);
  const [cardBrand, setCardBrand] = useState("visa");
  const [cardLast4, setCardLast4] = useState("");
  const [terms, setTerms] = useState(false);
  const [trialTerms, setTrialTerms] = useState(false);
  const [quote, setQuote] = useState(null);
  const [quoteNote, setQuoteNote] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [receipt, setReceipt] = useState(null);
  const [idemKey, setIdemKey] = useState("");
  const [copiedCmd, setCopiedCmd] = useState(false);

  const isUpiCountry = UPI_COUNTRY_CODES.has(String(country || "").toUpperCase());
  const baseBrands = cardBrands.length
    ? cardBrands.filter((b) => b.id !== "rupay" && b.id !== "upi")
    : DEFAULT_CARDS;
  const brands =
    quote && quote.country_code === country && Array.isArray(quote.supported_card_brands)
      ? quote.supported_card_brands
      : isUpiCountry
        ? [...baseBrands, ...REGIONAL_UPI_METHODS]
        : baseBrands;
  const isUpiSelected = cardBrand === "upi";

  useEffect(() => {
    if (!isUpiCountry && (cardBrand === "upi" || cardBrand === "rupay")) {
      setCardBrand("visa");
    }
    if (cardBrand === "upi" && cardLast4) {
      setCardLast4("");
    }
  }, [isUpiCountry, cardBrand, cardLast4]);

  useEffect(() => {
    if (!open || !plan) return;
    setCountry(defaultCountry);
    setCycle(defaultCycle);
    setSeats(Math.max(plan.min_seats || 1, 1));
    if (user?.email) setEmail(user.email);
    setCardBrand("visa");
    setCardLast4("");
    setTrialTerms(false);
    setError("");
    setReceipt(null);
    setIdemKey(makeIdemKey());
    setTimeout(() => (plan.id === "business" ? orgIdInputRef.current : emailInputRef.current)?.focus(), 0);
  }, [open, plan, user, defaultCountry, defaultCycle]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open || !plan) return undefined;
    let cancelled = false;
    apiRequest("/api/v1/public/quote", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        plan_tier: plan.id,
        country_code: country,
        seats: Math.max(1, parseInt(seats, 10) || 1),
        billing_cycle: cycle,
        platform: "both",
        customer_tax_id: taxId.trim() || null,
        is_b2b: isB2b,
        card_brand: cardBrand,
      }),
    })
      .then((res) => {
        if (cancelled) return;
        if (!res.ok || !res.data) {
          setQuote(null);
          setQuoteNote("Check country / Tax ID input to view tax calculation.");
          return;
        }
        setQuote(res.data);
        setQuoteNote(`${res.data.tax_note} ${res.data.tax_disclaimer}`);
      })
      .catch(() => {
        if (!cancelled) {
          setQuote(null);
          setQuoteNote("Unable to load quote right now.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, plan, country, seats, cycle, taxId, isB2b, cardBrand]);

  if (!open || !plan) return null;
  const countryMeta = countries.find((c) => c.country_code === country);
  const trialEligible = quote ? Boolean(quote.trial_eligible) : entitlement?.trial_eligible !== false;
  const trialEndDate = quote?.trial_ends_at ? String(quote.trial_ends_at).slice(0, 10) : "day 7";
  const firstChargeDate = quote?.first_charge_at
    ? String(quote.first_charge_at).slice(0, 10)
    : "day 8";

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    const cleanedLast4 = isUpiSelected ? "" : cardLast4.trim();
    if (cleanedLast4 && !/^\d{4}$/.test(cleanedLast4)) {
      setError("Enter exactly 4 digits for optional card reference, or leave blank.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest("/api/v1/public/subscribe", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": idemKey,
        },
        body: JSON.stringify({
          org_id: isBusiness ? orgId.trim() : null,
          org_name: isBusiness ? orgName.trim() : null,
          contact_email: email.trim(),
          plan_tier: plan.id,
          country_code: country,
          seats: Math.max(1, parseInt(seats, 10) || 1),
          billing_cycle: cycle,
          platform: "both",
          customer_tax_id: taxId.trim() || null,
          is_b2b: isB2b,
          card_brand: cardBrand,
          card_last4: cleanedLast4 || null,
          accepted_terms: terms,
          accepted_trial_terms: trialTerms,
        }),
      });
      if (!res.ok || !res.data) {
        setError(`Request rejected: ${JSON.stringify(res.data?.detail || res.status)}`);
        return;
      }
      setReceipt(res.data);
      if (onSubscribed) onSubscribed(res.data);
    } catch (err) {
      setError(`Network error: ${err.message || err}`);
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyCmd = async () => {
    if (!receipt) return;
    await copyToClipboard(receipt.install_command).catch(() => {});
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1600);
  };

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="modal-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="checkout-title"
      >
        <div className="modal-header">
          <div>
            <h2 id="checkout-title">
              {trialEligible ? "Start 7-Day Free Trial" : "Subscribe"} — {plan.name}
            </h2>
            <p className="muted">
              Signed in as {user?.display_name || user?.email}. Server-verified pricing &amp; tax.
            </p>
          </div>
          <button type="button" className="btn-chip" onClick={onClose} aria-label="Close checkout">
            Close
          </button>
        </div>

        {error ? (
          <div className="inline-alert inline-danger" role="alert">
            {error}
          </div>
        ) : null}

        {!receipt ? (
          <form className="checkout-form" onSubmit={handleSubmit}>
            {isBusiness ? (
              <div className="form-row-2">
                <div className="field">
                  <label htmlFor="co-org-id">Organization ID</label>
                  <input
                    ref={orgIdInputRef}
                    id="co-org-id"
                    type="text"
                    required
                    maxLength={64}
                    pattern="[A-Za-z0-9][A-Za-z0-9._-]*"
                    placeholder="acme-dev"
                    value={orgId}
                    onChange={(e) => setOrgId(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="co-org-name">Organization Name</label>
                  <input
                    id="co-org-name"
                    type="text"
                    required
                    maxLength={120}
                    placeholder="Acme Engineering"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                  />
                </div>
              </div>
            ) : null}

            <div className="form-row-2">
              <div className="field">
                <label htmlFor="co-email">Billing Email</label>
                <input
                  ref={emailInputRef}
                  id="co-email"
                  type="email"
                  required
                  maxLength={160}
                  placeholder={isBusiness ? "billing@company.com" : "you@example.com"}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <span className="control-label">Included Platforms</span>
                <div className="badge-glow">macOS &amp; Windows included (one plan)</div>
              </div>
            </div>

            <div className="form-row-2">
              <div className="field">
                <label htmlFor="co-country">Billing Country (calculates tax)</label>
                <select
                  id="co-country"
                  value={country}
                  onChange={(e) => setCountry(e.target.value)}
                >
                  {countries.map((c) => (
                    <option key={c.country_code} value={c.country_code}>
                      {c.country_name} — {c.currency} ({c.tax_name} {c.tax_rate_pct}%)
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="co-seats">
                  {plan.id === "business"
                    ? "Business Subscriptions (10 users each, incl. admin)"
                    : "Users Included"}
                </label>
                {plan.id === "individual" ? (
                  <input id="co-seats" type="number" min={1} max={1} readOnly value={1} />
                ) : (
                  <input
                    id="co-seats"
                    type="number"
                    min={plan.min_seats || 1}
                    max={plan.max_seats || 1000}
                    required
                    value={seats}
                    onChange={(e) => setSeats(e.target.value)}
                  />
                )}
                <span className="fine-print left">
                  {plan.id === "business"
                    ? (() => {
                        const total =
                          (plan.total_users_per_sub || 10) *
                          Math.max(1, parseInt(seats, 10) || 1);
                        return `Includes ${total} total users (1 Business Admin + up to ${Math.max(0, total - 1)} added users).`;
                      })()
                    : "Individual plan covers 1 user across macOS, Windows, and CI."}
                </span>
              </div>
            </div>

            <div className="form-row-2">
              <div className="field">
                <label htmlFor="co-cycle">Billing Cycle</label>
                <select id="co-cycle" value={cycle} onChange={(e) => setCycle(e.target.value)}>
                  <option value="monthly">Monthly Flat</option>
                  <option value="annual">Annual (Save 15%)</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="co-tax-id">
                  {countryMeta ? `${countryMeta.tax_id_label} (optional)` : "Tax ID (optional)"}
                </label>
                <input
                  id="co-tax-id"
                  type="text"
                  maxLength={32}
                  placeholder="GSTIN / VAT ID / ABN"
                  value={taxId}
                  onChange={(e) => setTaxId(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <span id="co-card-brand-label" className="control-label">
                {isUpiCountry
                  ? "Payment Method (Cards, RuPay & UPI)"
                  : "Credit Card Network (Global)"}
              </span>
              <div
                className="card-picker-grid"
                role="radiogroup"
                aria-labelledby="co-card-brand-label"
              >
                {brands.map((b) => {
                  const selected = cardBrand === b.id;
                  return (
                    <button
                      key={b.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      aria-label={b.label}
                      title={b.label}
                      className={`card-picker-btn${selected ? " is-selected" : ""}`}
                      onClick={() => setCardBrand(b.id)}
                    >
                      <CardBrandLogo id={b.id} label={b.label} size="md" />
                    </button>
                  );
                })}
              </div>
            </div>
            {isUpiSelected ? (
              <p className="fine-print left">
                UPI AutoPay mandate is authorized inside your UPI app (GPay, PhonePe, Paytm, BHIM).
                Never enter your UPI PIN or bank account number here.
              </p>
            ) : (
              <div className="field">
                <label htmlFor="co-card-last4">Card Last 4 Digits (optional)</label>
                <input
                  id="co-card-last4"
                  type="text"
                  inputMode="numeric"
                  maxLength={4}
                  pattern="\d{4}"
                  placeholder="4242"
                  value={cardLast4}
                  onChange={(e) => setCardLast4(e.target.value.replace(/\D/g, "").slice(0, 4))}
                />
              </div>
            )}
            <p className="fine-print left">
              PCI-safe checkout: never enter full card numbers or CVV here. Live charges tokenize
              cards via the hosted payment processor (e.g., Stripe Checkout).
            </p>

            <label className="checkbox-row" htmlFor="co-b2b">
              <input
                id="co-b2b"
                type="checkbox"
                checked={isB2b}
                onChange={(e) => setIsB2b(e.target.checked)}
              />
              <span>B2B registered buyer (apply cross-border reverse charge if eligible)</span>
            </label>

            {quote?.geo_price_note ? (
              <div className="inline-alert inline-warn" role="status">
                {quote.geo_price_note}
              </div>
            ) : null}

            <div className="quote-box" aria-live="polite">
              {quote?.price_floor_applied ? (
                <div className="quote-row">
                  <span>Pricing Baseline (Location Protected)</span>
                  <strong>{quote.pricing_country_code}</strong>
                </div>
              ) : null}
              <div className="quote-row">
                <span>Subtotal</span>
                <strong>
                  {quote
                    ? fmtMoney(quote.gross_subtotal_minor, quote.currency, quote.minor_unit_exponent)
                    : "—"}
                </strong>
              </div>
              {quote && quote.discount_minor > 0 ? (
                <div className="quote-row">
                  <span>Annual Discount (15%)</span>
                  <strong>
                    -{fmtMoney(quote.discount_minor, quote.currency, quote.minor_unit_exponent)}
                  </strong>
                </div>
              ) : null}
              <div className="quote-row">
                <span>
                  {quote
                    ? quote.reverse_charge_applied
                      ? `${quote.tax_name} (0% B2B Reverse Charge)`
                      : `${quote.tax_name} (${quote.effective_tax_rate_pct}%)`
                    : "Estimated Tax"}
                </span>
                <strong>
                  {quote
                    ? fmtMoney(quote.tax_amount_minor, quote.currency, quote.minor_unit_exponent)
                    : "—"}
                </strong>
              </div>
              <div className="quote-row">
                <span>
                  {trialEligible
                    ? `Day 8 Auto-Charge (${firstChargeDate}, if not canceled before day 7)`
                    : "Plan Total"}
                </span>
                <strong>
                  {quote
                    ? fmtMoney(quote.total_minor, quote.currency, quote.minor_unit_exponent)
                    : "—"}
                </strong>
              </div>
              <div className="quote-row quote-total">
                <span>Due Today</span>
                <strong>
                  {quote
                    ? fmtMoney(
                        quote.due_today_minor,
                        quote.currency,
                        quote.minor_unit_exponent
                      )
                    : "—"}
                </strong>
              </div>
              <p className="fine-print left">
                {quote && quote.currency !== "USD" && quote.fx_rate_used
                  ? (() => {
                      const r = Number(quote.fx_rate_used);
                      const formatted = Number.isFinite(r) ? r.toFixed(r < 10 ? 4 : 2) : quote.fx_rate_used;
                      return `${quote.fx_is_live ? "Live FX" : "Baseline FX"}: 1 USD = ${formatted} ${quote.currency}${quote.fx_updated_at ? ` (${quote.fx_updated_at})` : ""}. `;
                    })()
                  : ""}
                {quote?.trial_disclosure || ""} {quoteNote}
              </p>
            </div>

            <label className="checkbox-row" htmlFor="co-trial-terms">
              <input
                id="co-trial-terms"
                type="checkbox"
                required
                checked={trialTerms}
                onChange={(e) => setTrialTerms(e.target.checked)}
              />
              <span>
                {trialEligible
                  ? `I authorize starting a 7-day free trial and automatic billing on day 8 (${firstChargeDate}) unless I cancel before day 7 (${trialEndDate}). Failed charges retry at 8h, 24h, and 48h after day 7 and cancel after 3 failed attempts.`
                  : "I authorize recurring billing after payment confirmation (7-day trial already used on this account)."}
              </span>
            </label>

            <label className="checkbox-row" htmlFor="co-terms">
              <input
                id="co-terms"
                type="checkbox"
                required
                checked={terms}
                onChange={(e) => setTerms(e.target.checked)}
              />
              <span>
                I agree to the terms &amp; privacy notice. Payments for charged billing periods are
                non-refundable (except where required by applicable law); after cancellation, access
                continues until the end of the current paid period. Zero raw card numbers are
                collected here.
              </span>
            </label>

            <div className="modal-actions">
              <span className="badge-glow">
                {paymentsEnabled ? "Hosted Card Tokenization" : "PCI-Safe Trial Setup"}
              </span>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting
                  ? "Submitting…"
                  : trialEligible
                    ? "Continue to Payment Confirmation"
                    : "Continue to Payment"}
              </button>
            </div>
          </form>
        ) : (
          <div className="receipt-box" aria-live="polite">
            <div className={`inline-alert ${receipt.download_ready ? "inline-ok" : "inline-warn"}`}>
              {receipt.download_ready
                ? "Payment confirmed! Complete CodeClap code reviewer services are unlocked."
                : receipt.message ||
                  "Awaiting payment gateway confirmation. You can download macOS and Windows packages anytime; complete CodeClap code reviewer services unlock immediately once payment is confirmed and you will receive an email notification."}
            </div>
            <div className="receipt-grid">
              {[
                ["Subscription ID", receipt.subscription_id],
                ["Plan / Cycle", `${receipt.plan_name} (${receipt.billing_cycle})`],
                ...(receipt.plan_tier === "business"
                  ? [
                      [
                        "Team Access",
                        `10 total users (1 Admin + 9 added)`
                      ],
                    ]
                  : [["License", "1 user (Individual)"]]),
                ["Card Network", `${receipt.card_brand_label || receipt.card_brand}${receipt.card_last4 ? ` •••• ${receipt.card_last4}` : ""}`],
                [
                  "Subtotal (Pre-Tax)",
                  fmtMoney(
                    receipt.subtotal_minor ?? 0,
                    receipt.currency,
                    receipt.minor_unit_exponent
                  ),
                ],
                [
                  receipt.reverse_charge_applied
                    ? `${receipt.tax_name || "Tax"} (0% B2B Reverse Charge)`
                    : `${receipt.tax_name || "Tax"} (${receipt.tax_rate_pct ?? 0}%)`,
                  fmtMoney(
                    receipt.tax_amount_minor ?? 0,
                    receipt.currency,
                    receipt.minor_unit_exponent
                  ),
                ],
                [
                  "Final Total (incl. Tax)",
                  fmtMoney(
                    receipt.total_minor,
                    receipt.currency,
                    receipt.minor_unit_exponent
                  ),
                ],
                [
                  "Due Today",
                  fmtMoney(
                    receipt.due_today_minor ?? 0,
                    receipt.currency,
                    receipt.minor_unit_exponent
                  ),
                ],
                [
                  "First Charge",
                  receipt.first_charge_at
                    ? `${String(receipt.first_charge_at).slice(0, 10)} (${fmtMoney(
                        receipt.total_minor,
                        receipt.currency,
                        receipt.minor_unit_exponent
                      )})`
                    : fmtMoney(receipt.total_minor, receipt.currency, receipt.minor_unit_exponent),
                ],
                [
                  "Billing Country / Currency",
                  `${receipt.billing_country_code || receipt.country_code} / ${receipt.currency}`,
                ],
                ...(receipt.price_floor_applied
                  ? [["Pricing Baseline", `${receipt.pricing_country_code} (location protected)`]]
                  : []),
                ["Status", `${receipt.subscription_status} / ${receipt.payment_status}`],
              ].map(([label, val]) => (
                <div key={label}>
                  <div className="muted">{label}</div>
                  <strong>{val}</strong>
                </div>
              ))}
            </div>
            <div className="os-terminal">
              <div className="terminal-head">
                <span>{receipt.platform_name} Quickstart Command</span>
                <button type="button" className="btn-chip" onClick={handleCopyCmd}>
                  {copiedCmd ? "Copied!" : "Copy"}
                </button>
              </div>
              <pre className="terminal-body">{receipt.install_command}</pre>
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  onClose();
                  if (onOpenAccount) onOpenAccount();
                }}
              >
                {receipt.download_ready ? "Download Software Now" : "Check Payment Status"}
              </button>
              <button type="button" className="btn btn-outline btn-sm" onClick={onClose}>
                Done
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
