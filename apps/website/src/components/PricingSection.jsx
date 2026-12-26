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
    ? `${countryMeta.country_name} (${countryMeta.currency}) · ${countryMeta.tax_name} ${countryMeta.tax_rate_pct}% ` +
      (countryMeta.reverse_charge_supported
        ? "(B2B reverse charge eligible cross-border)"
        : `(${String(countryMeta.rate_type || "").replace("_", " ")})`)
    : error || "Loading localized pricing catalog…";

  return (
    <section id="pricing" className="section section-band">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Pricing</span>
          <h2>Flat per-seat plans. Zero per-review meters.</h2>
          <p>
            Every active plan includes both macOS and Windows downloads. Region is detected
            server-side; indirect tax recalculates from your selected billing country at checkout.
          </p>
        </div>

        <div className="pricing-bar reveal reveal-delay-1">
          <div
            className={`billing-toggle${activeCycle === "annual" ? " is-annual" : ""}`}
            role="group"
            aria-label="Billing cycle toggle"
          >
            <span className="billing-thumb" aria-hidden="true" />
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
              Annual <span className="save-pill">-15%</span>
            </button>
          </div>

          <div className="pricing-bar-meta">
            <span className="meta-note">macOS &amp; Windows included on every plan</span>
            <a href="#footer-country" className="inline-link">
              {countryMeta
                ? `${countryMeta.country_name} (${countryMeta.currency}) — change in footer`
                : "Select region in footer"}
            </a>
          </div>
        </div>

        <div className="tax-strip reveal reveal-delay-1" aria-live="polite">
          <span className="mono">{taxStripText}</span>
          {detectedMeta?.detected ? (
            <span className="geo-tag">
              Detected: {detectedMeta.country_name} ({detectedMeta.country_code})
            </span>
          ) : null}
          {catalog?.price_floor_applied ? (
            <span className="geo-tag geo-tag-warn">
              Location price floor: {catalog.pricing_country_code}
            </span>
          ) : null}
        </div>

        <div className="plans-grid reveal reveal-delay-2">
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
                <div className="plan-head">
                  <h3>{plan.name}</h3>
                  {plan.recommended ? <span className="plan-rec mono">Recommended</span> : null}
                </div>
                <div
                  key={`${plan.id}-${activeCycle}-${plan.currency}-${displayMinor}`}
                  className="plan-price mono price-swap"
                >
                  {fmtMoney(isFree ? 0 : displayMinor, plan.currency, plan.minor_unit_exponent)}
                </div>
                <div className="plan-meta">
                  {isFree
                    ? "Free with BYOK · macOS & Windows"
                    : `per seat / month${
                        activeCycle === "annual" ? " (billed annually)" : ""
                      } · min ${plan.min_seats} seat${plan.min_seats > 1 ? "s" : ""} + ${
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
                  {isFree ? "Activate Free Tier" : `Select ${plan.name}`}
                </button>
              </article>
            );
          })}
        </div>

        {countryMeta ? (
          <p className="fine-print left">
            {catalog.fx_disclaimer} {countryMeta.tax_note}{" "}
            {catalog.geo_disclaimer ? catalog.geo_disclaimer : ""}
          </p>
        ) : null}
      </div>
    </section>
  );
}
