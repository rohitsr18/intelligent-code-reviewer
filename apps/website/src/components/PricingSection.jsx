import { fmtMoney } from "../shared/format.js";
import { CardBrandLogo } from "./CardBrandLogo.jsx";

const DEFAULT_CARDS = [
  { id: "visa", label: "Visa" },
  { id: "mastercard", label: "Mastercard" },
  { id: "amex", label: "American Express" },
  { id: "jcb", label: "JCB" },
  { id: "diners", label: "Diners Club" },
];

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
  const trialDays = catalog?.trial_days || 7;
  const cards = catalog?.supported_card_brands?.length
    ? catalog.supported_card_brands
    : DEFAULT_CARDS;

  const taxStripText = countryMeta
    ? `${countryMeta.country_name} (${countryMeta.currency}) · Applicable taxes calculated at checkout`
    : error || "Loading localized pricing catalog…";

  return (
    <section id="pricing" className="section section-band">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Pricing · {trialDays}-Day Free Trial</span>
          <h2>{trialDays}-day free trial on every plan. Flat plan billing.</h2>
          <p>
            No free tier required—start any paid plan with a {trialDays}-day free trial ({countryMeta?.currency || "USD"}{" "}
            0 due today). Cancel anytime before day {trialDays}. If not canceled, billing starts
            automatically on day 8 (failed payments retry at 8h, 24h, and 48h after day 7).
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
          {countryMeta && countryMeta.currency !== "USD" && catalog?.fx_rate_used ? (
            <span className="geo-tag mono">
              {(() => {
                const r = Number(catalog.fx_rate_used);
                const formatted = Number.isFinite(r) ? r.toFixed(r < 10 ? 4 : 2) : catalog.fx_rate_used;
                return catalog.fx_is_live
                  ? `Live FX${catalog.fx_stale ? " (cached)" : ""}: 1 USD = ${formatted} ${countryMeta.currency}`
                  : `Baseline FX: 1 USD = ${formatted} ${countryMeta.currency}`;
              })()}
            </span>
          ) : null}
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
            const displayMinor =
              activeCycle === "annual"
                ? Math.round(plan.unit_monthly_minor * (1 - plan.annual_discount_pct / 100))
                : plan.unit_monthly_minor;
            return (
              <article
                key={plan.id}
                className={`plan-card${plan.recommended ? " is-recommended" : ""}`}
              >
                <div className="plan-head">
                  <h3>{plan.name}</h3>
                  {plan.recommended ? <span className="plan-rec mono">Most Popular</span> : null}
                </div>
                <div
                  key={`${plan.id}-${activeCycle}-${plan.currency}-${displayMinor}`}
                  className="plan-price mono price-swap"
                >
                  {fmtMoney(displayMinor, plan.currency, plan.minor_unit_exponent)}
                </div>
                <div className="plan-meta">
                  {plan.id === "business" ? (
                    <>
                      per subscription / month{activeCycle === "annual" ? " (billed annually)" : ""} ·{" "}
                      {plan.total_users_per_sub || 10} users incl. admin +{" "}
                      {countryMeta?.tax_name || "tax"} ·{" "}
                      <strong>{trialDays}-day free trial</strong>
                    </>
                  ) : (
                    <>
                      per month{activeCycle === "annual" ? " (billed annually)" : ""} · 1 user +{" "}
                      {countryMeta?.tax_name || "tax"} ·{" "}
                      <strong>{trialDays}-day free trial</strong>
                    </>
                  )}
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
                  Start {trialDays}-Day Free Trial
                </button>
              </article>
            );
          })}
        </div>

        <div className="card-brands-strip reveal" aria-label="Accepted payment methods">
          <span className="card-brands-label mono">
            {catalog?.upi_enabled
              ? `Accepted in ${countryMeta?.country_name || "your region"} (Cards, RuPay & UPI):`
              : "Accepted worldwide via tokenized checkout:"}
          </span>
          <div className="card-brands-list">
            {cards.map((b) => (
              <CardBrandLogo key={b.id} id={b.id} label={b.label} size="md" />
            ))}
          </div>
        </div>

        {countryMeta ? (
          <p className="fine-print left">
            {catalog.fx_disclaimer} {countryMeta.tax_note}{" "}
            {catalog.geo_disclaimer ? `${catalog.geo_disclaimer} ` : ""}
            codeClap does not bill per file or per re-review; optional BYOK model API usage is
            billed directly by your LLM provider, and standard fair-use rate limits apply.
          </p>
        ) : null}
      </div>
    </section>
  );
}
