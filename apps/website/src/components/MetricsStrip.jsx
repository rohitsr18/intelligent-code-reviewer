const FACTS = [
  { value: "15+", label: "Secret classes masked locally before any LLM request" },
  { value: "AST", label: "Syntax-checked fix patches and compressed signatures" },
  { value: "$0", label: "Per-file or re-review penalty fees on every plan" },
  { value: "13", label: "Fault-isolated services behind circuit breakers" },
];

export default function MetricsStrip() {
  return (
    <div className="fact-band" aria-label="Platform architecture facts">
      <div className="container fact-grid">
        {FACTS.map((fact) => (
          <div key={fact.label} className="fact-cell">
            <div className="fact-value mono">{fact.value}</div>
            <div className="fact-label">{fact.label}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
