import { fmtMoney } from "../shared/format.js";

export default function PricingSection({
  catalog,
  activeCycle,
  onCycleChange,
  onSelectPlan,
  error,
}) {
  const countryMeta = catalog?.active_country;
  const detectedMeta = catalog?.detected_country;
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
            No per-file surprise bills. Your region is detected automatically and pricing is
            protected server-side; tax is calculated for your selected billing country at checkout.
          </p>
        </div>

        <div className="pricing-controls reveal">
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
            <span className="control-label">Included Platforms</span>
            <div className="badge-glow">macOS &amp; Windows both included</div>
          </div>
          <div className="control-group">
            <span className="control-label">Region &amp; Currency</span>
            <a href="#footer-country" className="inline-link">
              {countryMeta
                ? `${countryMeta.country_name} (${countryMeta.currency}) — change in footer ↓`
                : "Select region in footer ↓"}
            </a>
          </div>
        </div>

        <div className="tax-strip reveal" aria-live="polite">
          <span>{taxStripText}</span>
          {detectedMeta?.detected ? (
            <span className="geo-pill">
              Location detected: {detectedMeta.country_name} ({detectedMeta.country_code})
            </span>
          ) : null}
          {catalog?.price_floor_applied ? (
            <span className="geo-pill geo-pill-warn">
              Anti-bypass price floor: {catalog.pricing_country_code}
            </span>
          ) : null}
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
            {catalog.fx_disclaimer} {countryMeta.tax_note}{" "}
            {catalog.geo_disclaimer ? catalog.geo_disclaimer : ""}
          </p>
        ) : null}
      </div>
    </section>
  );
}
