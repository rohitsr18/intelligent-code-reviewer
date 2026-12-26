import { fmtMoney } from "../../shared/format.js";

export default function BillingSummaryPanel({ billing = {}, paymentsEnabled, disclaimer }) {
  const exp = Number.isInteger(billing.minor_unit_exponent) ? billing.minor_unit_exponent : 2;
  const scopeLabel = billing.multi_currency ? ` (${billing.currency} primary)` : "";
  const kpis = [
    [`MRR Net${scopeLabel}`, fmtMoney(billing.mrr_cents, billing.currency, exp), "ok"],
    [`MRR Tax${scopeLabel}`, fmtMoney(billing.mrr_tax_minor, billing.currency, exp), ""],
    [`MRR Total${scopeLabel}`, fmtMoney(billing.mrr_total_minor, billing.currency, exp), ""],
    [
      `Collected${scopeLabel}`,
      fmtMoney(billing.collected_revenue_cents, billing.currency, exp),
      "",
    ],
    ["Active Subs", billing.subscriptions_active ?? 0, ""],
    [
      "Past Due",
      billing.subscriptions_past_due ?? 0,
      (billing.subscriptions_past_due || 0) > 0 ? "warn" : "",
    ],
    [
      "Failed Payments",
      billing.payments_failed ?? 0,
      (billing.payments_failed || 0) > 0 ? "danger" : "",
    ],
  ];

  const byCurrency = Object.values(billing.totals_by_currency || {}).sort((a, b) =>
    String(a.currency).localeCompare(String(b.currency))
  );

  return (
    <section className="panel" aria-label="Billing summary">
      <div className="panel-header">
        <h2 className="panel-title">Revenue &amp; Subscriptions</h2>
        <span className="badge">
          {paymentsEnabled
            ? "Stripe Webhook Active (PCI-Safe)"
            : "Manual / Enterprise Invoicing (PCI-Safe)"}
        </span>
      </div>
      <div className="kpi-grid">
        {kpis.map(([label, val, tone]) => (
          <div key={label} className={`kpi-card${tone ? ` kpi-${tone}` : ""}`}>
            <div className="hint-text">{label}</div>
            <div className="kpi-value">{String(val)}</div>
          </div>
        ))}
      </div>
      {byCurrency.length ? (
        <div className="kpi-grid">
          {byCurrency.map((entry) => {
            const cExp = Number.isInteger(entry.minor_unit_exponent)
              ? entry.minor_unit_exponent
              : 2;
            return (
              <div key={entry.currency} className="kpi-card">
                <div className="hint-text">
                  {entry.currency} Totals ({entry.subscriptions_active} active)
                </div>
                <div className="kpi-value">
                  {fmtMoney(entry.mrr_total_minor, entry.currency, cExp)}
                </div>
                <div className="hint-text">
                  Net MRR {fmtMoney(entry.mrr_subtotal_minor, entry.currency, cExp)} + Tax{" "}
                  {fmtMoney(entry.mrr_tax_minor, entry.currency, cExp)}
                </div>
                <div className="hint-text">
                  Collected {fmtMoney(entry.collected_total_minor, entry.currency, cExp)} (Tax{" "}
                  {fmtMoney(entry.collected_tax_minor, entry.currency, cExp)})
                </div>
              </div>
            );
          })}
        </div>
      ) : null}
      <p className="privacy-note">
        {disclaimer ||
          "Indicative calculation based on configured country tax table. Confirm nexus, exemptions, and statutory filing obligations with a qualified tax advisor or certified tax provider."}
      </p>
    </section>
  );
}
