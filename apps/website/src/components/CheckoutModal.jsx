import { useEffect, useRef, useState } from "react";
import { apiRequest } from "../shared/api.js";
import { copyToClipboard, fmtMoney, makeIdemKey } from "../shared/format.js";

export default function CheckoutModal({
  open,
  plan,
  user,
  countries = [],
  defaultCountry,
  defaultPlatform,
  defaultCycle,
  paymentsEnabled,
  onClose,
  onSubscribed,
}) {
  const orgIdInputRef = useRef(null);
  const [orgId, setOrgId] = useState("");
  const [orgName, setOrgName] = useState("");
  const [email, setEmail] = useState(user?.email || "");
  const [country, setCountry] = useState(defaultCountry);
  const [cycle, setCycle] = useState(defaultCycle);
  const [seats, setSeats] = useState(plan?.min_seats || 1);
  const [taxId, setTaxId] = useState("");
  const [isB2b, setIsB2b] = useState(false);
  const [terms, setTerms] = useState(false);
  const [quote, setQuote] = useState(null);
  const [quoteNote, setQuoteNote] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [receipt, setReceipt] = useState(null);
  const [idemKey, setIdemKey] = useState("");
  const [copiedCmd, setCopiedCmd] = useState(false);

  useEffect(() => {
    if (!open || !plan) return;
    setCountry(defaultCountry);
    setCycle(defaultCycle);
    setSeats(Math.max(plan.min_seats || 1, 1));
    if (user?.email) setEmail(user.email);
    setError("");
    setReceipt(null);
    setIdemKey(makeIdemKey());
    setTimeout(() => orgIdInputRef.current?.focus(), 0);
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
  }, [open, plan, country, seats, cycle, taxId, isB2b]);

  if (!open || !plan) return null;
  const countryMeta = countries.find((c) => c.country_code === country);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const res = await apiRequest("/api/v1/public/subscribe", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": idemKey,
        },
        body: JSON.stringify({
          org_id: orgId.trim(),
          org_name: orgName.trim(),
          contact_email: email.trim(),
          plan_tier: plan.id,
          country_code: country,
          seats: Math.max(1, parseInt(seats, 10) || 1),
          billing_cycle: cycle,
          platform: "both",
          customer_tax_id: taxId.trim() || null,
          is_b2b: isB2b,
          accepted_terms: terms,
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
            <h2 id="checkout-title">Subscribe — {plan.name}</h2>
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

            <div className="form-row-2">
              <div className="field">
                <label htmlFor="co-email">Billing Email</label>
                <input
                  id="co-email"
                  type="email"
                  required
                  maxLength={160}
                  placeholder="billing@company.com"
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
                <label htmlFor="co-seats">Seats</label>
                <input
                  id="co-seats"
                  type="number"
                  min={plan.min_seats || 1}
                  max={100000}
                  required
                  value={seats}
                  onChange={(e) => setSeats(e.target.value)}
                />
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
              <div className="quote-row quote-total">
                <span>Total Due</span>
                <strong>
                  {quote
                    ? fmtMoney(quote.total_minor, quote.currency, quote.minor_unit_exponent)
                    : "—"}
                </strong>
              </div>
              <p className="fine-print">{quoteNote}</p>
            </div>

            <label className="checkbox-row" htmlFor="co-terms">
              <input
                id="co-terms"
                type="checkbox"
                required
                checked={terms}
                onChange={(e) => setTerms(e.target.checked)}
              />
              <span>
                I agree to the terms &amp; privacy notice. Zero raw card numbers are collected here.
              </span>
            </label>

            <div className="modal-actions">
              <span className="badge-glow">
                {paymentsEnabled ? "Stripe Confirmation Required" : "PCI-Safe Invoice Checkout"}
              </span>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting ? "Submitting…" : "Confirm Subscription"}
              </button>
            </div>
          </form>
        ) : (
          <div className="receipt-box" aria-live="polite">
            <div className="inline-alert inline-ok">
              {receipt.download_ready
                ? "Subscription activated! Your OS software download is unlocked in My Account."
                : "Subscription request submitted! Downloads unlock automatically once payment is confirmed."}
            </div>
            <div className="receipt-grid">
              {[
                ["Subscription ID", receipt.subscription_id],
                ["Payment ID", receipt.payment_id],
                ["Plan / Cycle", `${receipt.plan_name} (${receipt.billing_cycle})`],
                ["Platform", receipt.platform_name],
                [
                  "Billing Country / Currency",
                  `${receipt.billing_country_code || receipt.country_code} / ${receipt.currency}`,
                ],
                ...(receipt.price_floor_applied
                  ? [["Pricing Baseline", `${receipt.pricing_country_code} (location protected)`]]
                  : []),
                ["Status", `${receipt.subscription_status} / ${receipt.payment_status}`],
                [
                  receipt.tax_name,
                  `${receipt.tax_rate_pct}% (${fmtMoney(
                    receipt.tax_amount_minor,
                    receipt.currency,
                    receipt.minor_unit_exponent
                  )})`,
                ],
                [
                  "Total",
                  fmtMoney(receipt.total_minor, receipt.currency, receipt.minor_unit_exponent),
                ],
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
              <a href="#account" className="btn btn-primary" onClick={onClose}>
                {receipt.download_ready ? "Download Software Now" : "View Subscription Status"}
              </a>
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
