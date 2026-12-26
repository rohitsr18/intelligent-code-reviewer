const ROWS = [
  {
    feature: "Cross-model review",
    codeclap: "Built-in",
    bots: "Single model",
    linters: "—",
  },
  {
    feature: "Local pre-push secret redaction",
    codeclap: "21 types · local",
    bots: "Cloud / post-push",
    linters: "Regex only",
  },
  {
    feature: "AST packet compression",
    codeclap: "Included",
    bots: "Raw diff",
    linters: "—",
  },
  {
    feature: "Evidence gate & auto-resolve",
    codeclap: "Enforced",
    bots: "Configurable",
    linters: "Rule-based",
  },
  {
    feature: "MCP & agentic security",
    codeclap: "Built-in",
    bots: "Limited",
    linters: "—",
  },
  {
    feature: "AI slop & bad-API checks",
    codeclap: "AST pass",
    bots: "Ad-hoc",
    linters: "Dead code only",
  },
  {
    feature: "Blast-radius merge risk score",
    codeclap: "0–100 score",
    bots: "Severity only",
    linters: "—",
  },
  {
    feature: "Postmortem memory & PromptGuard",
    codeclap: "Included",
    bots: "Prompts only",
    linters: "Static config",
  },
  {
    feature: "AST-verified batch auto-fix",
    codeclap: "Up to 500",
    bots: "Single issue",
    linters: "Limited",
  },
  {
    feature: "Private adapter tuning",
    codeclap: "Eval-gated",
    bots: "Prompt-only",
    linters: "—",
  },
  {
    feature: "Contract & architecture guards",
    codeclap: "Built-in",
    bots: "Limited",
    linters: "Partial",
  },
  {
    feature: "Licensing & service isolation",
    codeclap: "Flat · 13 services",
    bots: "Per-seat",
    linters: "Enterprise tier",
  },
];

export default function CompareSection() {
  return (
    <section id="compare" className="section section-band">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">At a Glance</span>
          <h2>Built differently by default.</h2>
          <p>High-level comparison across standard tool categories.</p>
        </div>

        <div className="compare-wrap reveal reveal-delay-1">
          <table className="compare-table">
            <thead>
              <tr>
                <th scope="col">Capability</th>
                <th scope="col" className="col-codeclap">
                  codeClap
                </th>
                <th scope="col">Standard PR Bots</th>
                <th scope="col">Static Linters</th>
              </tr>
            </thead>
            <tbody>
              {ROWS.map((row) => (
                <tr key={row.feature}>
                  <th scope="row">{row.feature}</th>
                  <td className="col-codeclap">
                    <span className="cmp-yes">
                      <span className="cmp-check" aria-hidden="true">
                        ✓
                      </span>
                      {row.codeclap}
                    </span>
                  </td>
                  <td className="cmp-muted">{row.bots}</td>
                  <td className="cmp-muted">{row.linters}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
