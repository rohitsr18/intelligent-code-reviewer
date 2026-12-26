import { fmtMoney } from "../../shared/format.js";

export default function PricingSection({
  catalog,
  activeCountry,
  activeCycle,
  activePlatform,
  onCountryChange,
  onCycleChange,
  onPlatformChange,
  onSelectPlan,
  error,
}) {
  const countryMeta = catalog?.active_country;
  const countries = catalog?.countries || [];
  const plans = catalog?.plans || [];

  const taxStripText = countryMeta
    ? `Showing prices for ${countryMeta.country_name} in ${countryMeta.currency} • Applicable tax: ${countryMeta.tax_name} ${countryMeta.tax_rate_pct}% ` +
      (countryMeta.reverse_charge_supported
        ? "(B2B reverse charge eligible cross-border)"
        : `(${String(countryMeta.rate_type || "").replace("_", " ")})`)
    : error || "Loading localized pricing catalog…";

  return (
    <section id="pricing" className="section">
      <div className="container">
        <div className="section-head reveal">
          <span className="section-kicker">Predictable Flat Pricing</span>
          <h2>Local currency. Country taxes. Live admin sync.</h2>
          <p>
            No per-file surprise bills. Pick your country and billing cycle — prices and indirect
            taxes calculate on the server and sync directly with <code>/admin</code>.
          </p>
        </div>

        <div className="pricing-controls reveal">
          <div className="control-group">
            <label htmlFor="pricing-country">Country / Currency &amp; Tax</label>
            <select
              id="pricing-country"
              value={activeCountry}
              onChange={(e) => onCountryChange(e.target.value)}
            >
              {countries.map((c) => (
                <option key={c.country_code} value={c.country_code}>
                  {c.country_name} — {c.currency} ({c.tax_name} {c.tax_rate_pct}%)
                </option>
              ))}
            </select>
          </div>
          <div className="control-group">
            <span className="control-label">Billing Cycle</span>
            <div className="billing-toggle" role="group" aria-label="Billing cycle toggle">
              <button
                type="button"
                className={`toggle-btn${activeCycle === "monthly" ? " is-active" : ""}`}
                aria-pressed={activeCycle === "monthly"}
                onClick={() => onCycleChange("monthly")}
              >
                Monthly
              </button>
              <button
                type="button"
                className={`toggle-btn${activeCycle === "annual" ? " is-active" : ""}`}
                aria-pressed={activeCycle === "annual"}
                onClick={() => onCycleChange("annual")}
              >
                Annual <span className="save-pill">Save 15%</span>
              </button>
            </div>
          </div>
          <div className="control-group">
            <label htmlFor="pricing-platform">Default OS</label>
            <select
              id="pricing-platform"
              value={activePlatform}
              onChange={(e) => onPlatformChange(e.target.value)}
            >
              <option value="macos">macOS (Apple Silicon &amp; Intel)</option>
              <option value="windows">Windows 10 / 11</option>
              <option value="both">macOS + Windows Team</option>
            </select>
          </div>
        </div>

        <div className="tax-strip reveal" aria-live="polite">
          {taxStripText}
        </div>

        <div className="plans-grid reveal">
          {plans.map((plan) => {
            const isFree = plan.unit_monthly_minor === 0;
            const displayMinor =
              activeCycle === "annual" && !isFree
                ? Math.round(plan.unit_monthly_minor * (1 - plan.annual_discount_pct / 100))
                : plan.unit_monthly_minor;
            return (
              <article
                key={plan.id}
                className={`plan-card${plan.recommended ? " is-recommended" : ""}`}
              >
                {plan.recommended ? <span className="badge-glow">Most Popular</span> : null}
                <h3>{plan.name}</h3>
                <div className="plan-price">
                  {fmtMoney(isFree ? 0 : displayMinor, plan.currency, plan.minor_unit_exponent)}
                </div>
                <div className="plan-meta">
                  {isFree
                    ? "Forever free with BYOK • macOS & Windows"
                    : `per seat / month${
                        activeCycle === "annual" ? " (billed annually, 15% off)" : ""
                      } • min ${plan.min_seats} seat${plan.min_seats > 1 ? "s" : ""} + ${
                        countryMeta?.tax_name || "tax"
                      }`}
                </div>
                <ul className="plan-features">
                  {plan.features.map((feat) => (
                    <li key={feat}>{feat}</li>
                  ))}
                </ul>
                <button
                  type="button"
                  className={`btn ${plan.recommended ? "btn-primary" : "btn-outline"}`}
                  onClick={(e) => onSelectPlan(plan.id, e.currentTarget)}
                >
                  {isFree ? "Activate Free Tier" : `Choose ${plan.name}`}
                </button>
              </article>
            );
          })}
        </div>

        {countryMeta ? (
          <p className="fine-print reveal">
            {catalog.fx_disclaimer} {countryMeta.tax_note}
          </p>
        ) : null}
      </div>
    </section>
  );
}
