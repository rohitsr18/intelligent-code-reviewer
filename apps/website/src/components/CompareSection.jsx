const ROWS = [
  {
    feature: "Cross-family model review (anti-echo-chamber)",
    codeclap: "Built-in toggle",
    competitors: "Single default model",
    sast: "Not applicable",
  },
  {
    feature: "Local pre-push secret & proprietary redaction",
    codeclap: "21 types · local first",
    competitors: "Cloud / post-push",
    sast: "Local regex only",
  },
  {
    feature: "Zero-token Tier-1 gate + AST packet compression",
    codeclap: "Included",
    competitors: "Broad diff forwarding",
    sast: "Static rules only",
  },
  {
    feature: "Evidence-gated comments + quiet digest + auto-resolve",
    codeclap: "Enforced",
    competitors: "Varies by config",
    sast: "Rule-based",
  },
  {
    feature: "MCP tool-scope & prompt-injection scanner",
    codeclap: "Built-in gate",
    competitors: "Not documented",
    sast: "Not covered",
  },
  {
    feature: "AI slop, fake-API & missing branch-test detector",
    codeclap: "Zero-LLM AST pass",
    competitors: "General smells only",
    sast: "Dead code only",
  },
  {
    feature: "Blast-radius merge risk score (0–100) & routing",
    codeclap: "Churn + fan-in score",
    competitors: "Severity blockers",
    sast: "Not applicable",
  },
  {
    feature: "Postmortem rule memory + PromptGuard profiles",
    codeclap: "Included",
    competitors: "Custom prompts only",
    sast: "Static configs",
  },
  {
    feature: "AST-verified batch auto-fix (up to 500 findings)",
    codeclap: "Syntax-checked sweep",
    competitors: "Single-issue / CVE",
    sast: "Limited autofix",
  },
  {
    feature: "Private Vertex AI adapter tuning + eval rollback",
    codeclap: "DLP + IP-attested",
    competitors: "Prompt-level only",
    sast: "Not applicable",
  },
  {
    feature: "Contract drift, clean-arch & artifact sweep",
    codeclap: "Built-in checks",
    competitors: "Not documented",
    sast: "Partial rules",
  },
  {
    feature: "Pricing, OS license & fault isolation",
    codeclap: "Flat · macOS+Win · 13 svc",
    competitors: "Per-seat modular",
    sast: "Enterprise tier",
  },
];

export default function CompareSection() {
  return (
    <section id="compare" className="section section-band">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Side-by-Side</span>
          <h2>Key differences, stated plainly.</h2>
          <p>
            Summary based on publicly documented default behavior—verify vendor tiers for current
            packaging.
          </p>
        </div>

        <div className="compare-wrap reveal reveal-delay-1">
          <table className="compare-table">
            <thead>
              <tr>
                <th scope="col">Unique Capability</th>
                <th scope="col" className="col-codeclap">
                  codeClap
                </th>
                <th scope="col">CodeAnt AI &amp; Similar Bots</th>
                <th scope="col">Traditional SAST</th>
              </tr>
            </thead>
            <tbody>
              {ROWS.map((row) => (
                <tr key={row.feature}>
                  <th scope="row">{row.feature}</th>
                  <td className="col-codeclap">
                    <span className="cmp-yes">{row.codeclap}</span>
                  </td>
                  <td className="cmp-muted">{row.competitors}</td>
                  <td className="cmp-muted">{row.sast}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
