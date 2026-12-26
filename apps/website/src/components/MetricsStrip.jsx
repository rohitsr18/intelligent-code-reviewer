const FACTS = [
  { value: "21", label: "Named secret classes masked locally before any LLM request" },
  { value: "AST", label: "Syntax-checked fix patches and compressed signatures" },
  { value: "$0", label: "Per-file or re-review fees billed by codeClap (BYOK tokens excluded)" },
  { value: "13", label: "Fault-isolated services behind circuit breakers" },
];

export default function MetricsStrip() {
  return (
    <div className="fact-band" aria-label="Platform architecture facts">
      <div className="container fact-grid reveal">
        {FACTS.map((fact, idx) => (
          <div key={fact.label} className={`fact-cell stagger-${idx}`}>
            <div className="fact-value mono">{fact.value}</div>
            <div className="fact-label">{fact.label}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
