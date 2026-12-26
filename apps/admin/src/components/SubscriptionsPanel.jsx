import { useEffect, useState } from "react";
import { apiRequest } from "../shared/api.js";
import { fmtMoney, parseMajorToMinor, parseOverrideBps } from "../shared/format.js";

export default function SubscriptionsPanel({
  subscriptions = [],
  profiles = [],
  sellerCountry,
  onMutated,
  onError,
  onStatus,
}) {
  const [orgId, setOrgId] = useState("");
  const [orgName, setOrgName] = useState("");
  const [countryCode, setCountryCode] = useState(sellerCountry || "US");
  const [userPickedCountry, setUserPickedCountry] = useState(false);
  const [planTier, setPlanTier] = useState("individual");
  const [amountMajor, setAmountMajor] = useState("19.00");
  const [seats, setSeats] = useState("1");
  const [taxId, setTaxId] = useState("");
  const [taxOverride, setTaxOverride] = useState("");
  const [maskedPm, setMaskedPm] = useState("");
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
          setPreview("Unable to calculate tax preview (check Tax ID / inputs).");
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
      onError("Monthly amount must be a valid non-negative number.");
      return;
    }
    const ov = parseOverrideBps(taxOverride);
    if (!ov.valid) {
      onError("Tax override must be between 0% and 50%.");
      return;
    }
    const seatNum = Number(seats.trim());
    if (!seats.trim() || !Number.isInteger(seatNum) || seatNum < 1) {
      onError("Seats must be a positive whole number.");
      return;
    }
    try {
      const res = await apiRequest("/api/v1/admin/subscriptions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          org_id: orgId.trim(),
          org_name: orgName.trim(),
          country_code: countryCode,
          platform: "both",
          plan_tier: planTier,
          monthly_amount_cents: minor,
          customer_tax_id: taxId.trim() || null,
          is_b2b: isB2b,
          tax_rate_override_bps: ov.bps,
          seats: seatNum,
          masked_payment_method: maskedPm.trim() || null,
        }),
      });
      if (!res.ok) {
        onError(`Subscription rejected: ${JSON.stringify(res.data?.detail || res.status)}`);
        return;
      }
      onStatus("Subscription added with country currency and tax calculation.");
      setOrgId("");
      setOrgName("");
      setTaxId("");
      setTaxOverride("");
      setMaskedPm("");
      setIsB2b(false);
      await onMutated();
    } catch (err) {
      onError(`Subscription request failed: ${err.message || err}`);
    }
  };

  const handleStatus = async (subId, nextStatus) => {
    onError("");
    try {
      const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(subId)}/status`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: nextStatus }),
      });
      if (!res.ok) {
        onError(`Failed to update subscription: HTTP ${res.status}`);
        return;
      }
      onStatus(`Subscription ${subId} set to ${nextStatus}.`);
      await onMutated();
    } catch (err) {
      onError(`Failed to update subscription: ${err.message || err}`);
    }
  };

  return (
    <section className="panel" aria-label="Subscriptions">
      <div className="panel-header">
        <h2 className="panel-title">Subscriptions (Country Currency &amp; Tax)</h2>
        <span className="badge">
          {profile
            ? `Currency: ${profile.currency} (${profile.tax_name} ${profile.tax_rate_pct}%)`
            : "Currency: USD"}
        </span>
      </div>
      <form className="form-grid form-grid-2" onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="sub-org-id">Organization ID</label>
          <input
            id="sub-org-id"
            type="text"
            required
            maxLength={64}
            placeholder="acme-corp"
            value={orgId}
            onChange={(e) => setOrgId(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="sub-org-name">Organization Name</label>
          <input
            id="sub-org-name"
            type="text"
            required
            maxLength={120}
            placeholder="Acme Corp"
            value={orgName}
            onChange={(e) => setOrgName(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="sub-country-code">Customer Country</label>
          <select
            id="sub-country-code"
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
          <span className="hint-text">Included Platforms</span>
          <span className="badge">macOS + Windows (Unified Plan)</span>
        </div>
        <div className="field">
          <label htmlFor="sub-plan-tier">Plan Tier</label>
          <select
            id="sub-plan-tier"
            value={planTier}
            onChange={(e) => setPlanTier(e.target.value)}
          >
            <option value="individual">Individual (1 user · 7-day trial)</option>
            <option value="business">Business ($150 · 10 users incl. admin · 7-day trial)</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="sub-amount-major">
            Monthly Subtotal ({profile ? profile.currency : "USD"}, Pre-Tax)
          </label>
          <input
            id="sub-amount-major"
            type="text"
            inputMode="decimal"
            value={amountMajor}
            onChange={(e) => setAmountMajor(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="sub-seats">Seats</label>
          <input
            id="sub-seats"
            type="text"
            inputMode="numeric"
            value={seats}
            onChange={(e) => setSeats(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="sub-tax-id">
            {profile ? `${profile.tax_id_label} (optional)` : "Customer Tax ID (optional)"}
          </label>
          <input
            id="sub-tax-id"
            type="text"
            maxLength={32}
            placeholder="GSTIN / VAT ID / ABN"
            value={taxId}
            onChange={(e) => setTaxId(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="sub-tax-override">Tax Rate Override % (optional)</label>
          <input
            id="sub-tax-override"
            type="text"
            inputMode="decimal"
            placeholder="e.g. 8.25 for US state tax"
            value={taxOverride}
            onChange={(e) => setTaxOverride(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="sub-masked-pm">Masked Payment Method (never PAN)</label>
          <input
            id="sub-masked-pm"
            type="text"
            maxLength={64}
            placeholder="Invoice / Visa last4 4242"
            value={maskedPm}
            onChange={(e) => setMaskedPm(e.target.value)}
          />
        </div>
        <div className="field">
          <label className="badge" htmlFor="sub-is-b2b">
            <input
              id="sub-is-b2b"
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
            Add Subscription
          </button>
        </div>
      </form>
      <div className="data-table-wrap">
        <table>
          <caption className="sr-only">Customer subscriptions</caption>
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Organization</th>
              <th scope="col">Platform</th>
              <th scope="col">Country</th>
              <th scope="col">Tier</th>
              <th scope="col">Status</th>
              <th scope="col">Subtotal</th>
              <th scope="col">Tax</th>
              <th scope="col">Total</th>
              <th scope="col">Seats</th>
              <th scope="col">Users</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {!subscriptions.length ? (
              <tr>
                <td colSpan={12} className="hint-text">
                  No subscriptions yet.
                </td>
              </tr>
            ) : (
              subscriptions.map((s) => {
                const exp = Number.isInteger(s.minor_unit_exponent) ? s.minor_unit_exponent : 2;
                const taxLabel = s.reverse_charge_applied
                  ? `${s.tax_name} 0% (RC)`
                  : `${s.tax_name} ${s.tax_rate_pct}% (${fmtMoney(s.tax_amount_minor, s.currency, exp)})`;
                const usersLabel =
                  s.plan_tier === "business"
                    ? `${(s.members_count || 0) + 1}/${(s.max_member_users || 9) + 1} (incl. admin)`
                    : "1";
                return (
                  <tr key={s.subscription_id}>
                    <td>{s.subscription_id}</td>
                    <td>
                      {s.org_name} ({s.org_id})
                    </td>
                    <td>{s.platform || "web"}</td>
                    <td>
                      {s.country_code} / {s.currency}
                    </td>
                    <td>{s.plan_tier}</td>
                    <td>
                      {s.status}
                      {s.payment_attempts > 0
                        ? ` (${s.payment_attempts}/${s.max_payment_attempts || 3})`
                        : ""}
                    </td>
                    <td>{fmtMoney(s.subtotal_minor ?? s.monthly_amount_cents, s.currency, exp)}</td>
                    <td>{taxLabel}</td>
                    <td>
                      {fmtMoney(s.total_with_tax_minor ?? s.monthly_amount_cents, s.currency, exp)}
                    </td>
                    <td>{s.seats}</td>
                    <td>{usersLabel}</td>
                    <td>
                      <div className="meta-chips">
                        {s.status !== "active" && s.status !== "canceled" ? (
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            onClick={() => handleStatus(s.subscription_id, "active")}
                          >
                            Activate
                          </button>
                        ) : null}
                        {s.status !== "canceled" ? (
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={() => handleStatus(s.subscription_id, "canceled")}
                          >
                            Cancel
                          </button>
                        ) : null}
                      </div>
                    </td>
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
