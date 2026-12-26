import { useEffect, useState } from "react";
import { apiRequest } from "../../shared/api.js";
import { fmtMoney, parseMajorToMinor, parseOverrideBps } from "../../shared/format.js";

export default function PaymentsPanel({
  payments = [],
  profiles = [],
  sellerCountry,
  onMutated,
  onError,
  onStatus,
}) {
  const [orgId, setOrgId] = useState("");
  const [countryCode, setCountryCode] = useState(sellerCountry || "US");
  const [userPickedCountry, setUserPickedCountry] = useState(false);
  const [amountMajor, setAmountMajor] = useState("299.00");
  const [payStatus, setPayStatus] = useState("succeeded");
  const [taxId, setTaxId] = useState("");
  const [taxOverride, setTaxOverride] = useState("");
  const [invoiceId, setInvoiceId] = useState("");
  const [isB2b, setIsB2b] = useState(false);
  const [preview, setPreview] = useState("");

  useEffect(() => {
    if (!userPickedCountry && sellerCountry && profiles.some((p) => p.country_code === sellerCountry)) {
      setCountryCode(sellerCountry);
    }
  }, [sellerCountry, profiles, userPickedCountry]);

  const profile =
    profiles.find((p) => p.country_code === countryCode) ||
    profiles.find((p) => p.country_code === sellerCountry) ||
    null;

  useEffect(() => {
    if (!profile) return undefined;
    const minor = parseMajorToMinor(amountMajor, profile.minor_unit_exponent);
    const ov = parseOverrideBps(taxOverride);
    if (minor === null) {
      setPreview("Enter a valid non-negative subtotal amount.");
      return undefined;
    }
    if (!ov.valid) {
      setPreview("Tax override must be between 0% and 50%.");
      return undefined;
    }
    let cancelled = false;
    apiRequest("/api/v1/admin/tax-quote", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        country_code: profile.country_code,
        subtotal_minor: minor,
        customer_tax_id: taxId.trim() || null,
        is_b2b: isB2b,
        tax_rate_override_bps: ov.bps,
      }),
    })
      .then((res) => {
        if (cancelled) return;
        if (!res.ok || !res.data) {
          setPreview("Unable to calculate tax preview.");
          return;
        }
        const q = res.data;
        const rc = q.reverse_charge_applied ? " [B2B Reverse Charge]" : "";
        setPreview(
          `${fmtMoney(q.subtotal_minor, q.currency, q.minor_unit_exponent)} + ${q.tax_name} ${q.effective_tax_rate_pct}% ` +
            `(${fmtMoney(q.tax_amount_minor, q.currency, q.minor_unit_exponent)}) = ` +
            `${fmtMoney(q.total_minor, q.currency, q.minor_unit_exponent)}${rc}`
        );
      })
      .catch(() => {
        if (!cancelled) setPreview("Tax preview unavailable.");
      });
    return () => {
      cancelled = true;
    };
  }, [profile, amountMajor, taxId, taxOverride, isB2b]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    onError("");
    const exp = profile ? profile.minor_unit_exponent : 2;
    const minor = parseMajorToMinor(amountMajor, exp);
    if (minor === null) {
      onError("Payment amount must be a valid non-negative number.");
      return;
    }
    const ov = parseOverrideBps(taxOverride);
    if (!ov.valid) {
      onError("Tax override must be between 0% and 50%.");
      return;
    }
    try {
      const res = await apiRequest("/api/v1/admin/payments", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          org_id: orgId.trim(),
          country_code: countryCode,
          amount_cents: minor,
          status: payStatus,
          customer_tax_id: taxId.trim() || null,
          is_b2b: isB2b,
          tax_rate_override_bps: ov.bps,
          external_invoice_id: invoiceId.trim() || null,
        }),
      });
      if (!res.ok) {
        onError(`Payment rejected: ${JSON.stringify(res.data?.detail || res.status)}`);
        return;
      }
      onStatus("Payment recorded with country currency and tax calculation.");
      setOrgId("");
      setTaxId("");
      setTaxOverride("");
      setInvoiceId("");
      setIsB2b(false);
      await onMutated();
    } catch (err) {
      onError(`Payment request failed: ${err.message || err}`);
    }
  };

  return (
    <section className="panel" aria-label="Payments ledger">
      <div className="panel-header">
        <h2 className="panel-title">Payments Ledger</h2>
        <span className="badge">
          {profile
            ? `Currency: ${profile.currency} (${profile.tax_name} ${profile.tax_rate_pct}%)`
            : "Currency: USD"}
        </span>
      </div>
      <form className="form-grid form-grid-2" onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="pay-org-id">Organization ID</label>
          <input
            id="pay-org-id"
            type="text"
            required
            maxLength={64}
            placeholder="acme-corp"
            value={orgId}
            onChange={(e) => setOrgId(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="pay-country-code">Customer Country</label>
          <select
            id="pay-country-code"
            value={countryCode}
            onChange={(e) => {
              setUserPickedCountry(true);
              setCountryCode(e.target.value);
            }}
          >
            {profiles.map((p) => (
              <option key={p.country_code} value={p.country_code}>
                {p.country_name} ({p.currency} — {p.tax_name} {p.tax_rate_pct}%)
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="pay-amount-major">
            Subtotal Amount ({profile ? profile.currency : "USD"}, Pre-Tax)
          </label>
          <input
            id="pay-amount-major"
            type="text"
            inputMode="decimal"
            value={amountMajor}
            onChange={(e) => setAmountMajor(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="pay-status">Status</label>
          <select id="pay-status" value={payStatus} onChange={(e) => setPayStatus(e.target.value)}>
            <option value="succeeded">Succeeded</option>
            <option value="pending">Pending</option>
            <option value="failed">Failed</option>
            <option value="refunded">Refunded</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="pay-tax-id">
            {profile ? `${profile.tax_id_label} (optional)` : "Customer Tax ID (optional)"}
          </label>
          <input
            id="pay-tax-id"
            type="text"
            maxLength={32}
            placeholder="GSTIN / VAT ID / ABN"
            value={taxId}
            onChange={(e) => setTaxId(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="pay-tax-override">Tax Rate Override % (optional)</label>
          <input
            id="pay-tax-override"
            type="text"
            inputMode="decimal"
            placeholder="e.g. 13 for ON HST"
            value={taxOverride}
            onChange={(e) => setTaxOverride(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="pay-invoice-id">External Invoice ID (optional)</label>
          <input
            id="pay-invoice-id"
            type="text"
            maxLength={128}
            placeholder="inv_2026_001"
            value={invoiceId}
            onChange={(e) => setInvoiceId(e.target.value)}
          />
        </div>
        <div className="field">
          <label className="badge" htmlFor="pay-is-b2b">
            <input
              id="pay-is-b2b"
              type="checkbox"
              checked={isB2b}
              onChange={(e) => setIsB2b(e.target.checked)}
            />
            B2B Customer (reverse charge if eligible)
          </label>
          <div className="hint-text" aria-live="polite">
            {preview}
          </div>
        </div>
        <div className="action-row">
          <button type="submit" className="btn btn-sm btn-primary">
            Record Payment
          </button>
        </div>
      </form>
      <div className="data-table-wrap">
        <table>
          <caption className="sr-only">Recorded customer payments</caption>
          <thead>
            <tr>
              <th scope="col">Payment ID</th>
              <th scope="col">Org</th>
              <th scope="col">Country</th>
              <th scope="col">Subtotal</th>
              <th scope="col">Tax</th>
              <th scope="col">Total</th>
              <th scope="col">Status</th>
              <th scope="col">Provider</th>
              <th scope="col">Recorded</th>
            </tr>
          </thead>
          <tbody>
            {!payments.length ? (
              <tr>
                <td colSpan={9} className="hint-text">
                  No payments recorded yet.
                </td>
              </tr>
            ) : (
              payments.map((p) => {
                const exp = Number.isInteger(p.minor_unit_exponent) ? p.minor_unit_exponent : 2;
                const taxLabel = p.reverse_charge_applied
                  ? `${p.tax_name} 0% (RC)`
                  : `${p.tax_name} ${p.tax_rate_pct}% (${fmtMoney(p.tax_amount_minor, p.currency, exp)})`;
                return (
                  <tr key={p.payment_id}>
                    <td>{p.payment_id}</td>
                    <td>{p.org_id}</td>
                    <td>
                      {p.country_code} / {p.currency}
                    </td>
                    <td>{fmtMoney(p.subtotal_minor ?? p.amount_cents, p.currency, exp)}</td>
                    <td>{taxLabel}</td>
                    <td>{fmtMoney(p.total_minor ?? p.amount_cents, p.currency, exp)}</td>
                    <td>{p.status}</td>
                    <td>{p.provider}</td>
                    <td>{p.recorded_at ? new Date(p.recorded_at).toLocaleString() : ""}</td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
