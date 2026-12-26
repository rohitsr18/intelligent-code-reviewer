const ROWS = [
  {
    feature: "Cross-family model review (anti-echo-chamber)",
    codeclap: "Built-in toggle",
    aiBots: "Usually single model",
    sast: "Not applicable",
  },
  {
    feature: "Pre-push local secret & proprietary block redaction",
    codeclap: "Included (15+ patterns)",
    aiBots: "Post-push / cloud",
    sast: "Local regex only",
  },
  {
    feature: "Zero-token Tier-1 pass + AST-compressed packet",
    codeclap: "Yes",
    aiBots: "Rare",
    sast: "Static rules only",
  },
  {
    feature: "Evidence-gated comments + auto-resolve quiet mode",
    codeclap: "Enforced",
    aiBots: "Varies by tuning",
    sast: "Rule-based",
  },
  {
    feature: "MCP tool-scope & prompt-injection checks",
    codeclap: "Built-in scanner",
    aiBots: "Limited",
    sast: "Limited coverage",
  },
  {
    feature: "AI slop, dead code & unknown-API heuristics",
    codeclap: "Included",
    aiBots: "Ad-hoc prompting",
    sast: "Partial (dead code)",
  },
  {
    feature: "Pricing & OS entitlement",
    codeclap: "Flat seat · macOS + Win",
    aiBots: "Often usage / per-PR",
    sast: "Often enterprise tier",
  },
];

export default function CompareSection() {
  return (
    <section id="compare" className="section section-band">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">How It Differs</span>
          <h2>Architectural differences, stated plainly.</h2>
          <p>
            General category comparison based on typical default behavior—no fabricated benchmarks
            or unverified claims.
          </p>
        </div>

        <div className="compare-wrap reveal reveal-delay-1">
          <table className="compare-table">
            <thead>
              <tr>
                <th scope="col">Capability</th>
                <th scope="col" className="col-codeclap">
                  codeClap
                </th>
                <th scope="col">Typical AI PR Bots</th>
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
                  <td className="cmp-muted">{row.aiBots}</td>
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
