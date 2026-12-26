import { useEffect, useRef, useState } from "react";

const DEMO_SCENARIOS = [
  {
    key: "inversion",
    label: "Inversion",
    title: "code-sarathi • model-inversion",
    badges: ["Author: Claude", "Reviewer: Gemini", "Anti-Echo-Chamber"],
    code:
      "def refund_order(order_id, amount):\n" +
      "    order = db.get(order_id)\n" +
      "    # Missed idempotency & race condition check\n" +
      "    order.status = 'refunded'\n" +
      "    gateway.refund(order.charge_id, amount)",
    finding:
      "HIGH [Evidence: lines 2-5]: Check-then-act race allows double refunds. Add atomic DB lock + Idempotency-Key before calling gateway.refund().",
  },
  {
    key: "redaction",
    label: "Redaction",
    title: "code-sarathi • pre-push-gatekeeper",
    badges: ["macOS / Windows CLI", "15+ Secrets Masked", "Zero Leak"],
    code:
      "- STRIPE_KEY=\"sk_live_[REDACTED_SECRET]\"\n" +
      "- # PROPRIETARY_BEGIN ... PROPRIETARY_END\n" +
      "+ STRIPE_KEY=\"[REDACTED_SECRET_1]\"\n" +
      "+ # [REDACTED_PROPRIETARY_BLOCK_1]",
    finding:
      "PRE-PUSH SAFE: Sensitive token and proprietary block redacted locally on your machine before building the compressed AST Review Packet.",
  },
  {
    key: "mcp",
    label: "MCP Gate",
    title: "code-sarathi • mcp-security-gate",
    badges: ["AI-Native Security", "Tool Scope Guard", "OWASP LLM"],
    code:
      "@mcp.tool(scopes=['*'])\n" +
      "def run_admin_query(sql: str):\n" +
      "    return db.execute(f'SELECT * FROM users WHERE {sql}')",
    finding:
      "CRITICAL [MCP-001]: Overly permissive '*' tool scope + unsanitized prompt-to-SQL sink. Enforce least-privilege scope and parameterized queries.",
  },
  {
    key: "slop",
    label: "AI Slop",
    title: "code-sarathi • ai-slop-detector",
    badges: ["Hallucination Check", "Dead Code", "Branch Test Gap"],
    code:
      "class AbstractUserFactoryWrapper:\n" +
      "    def build(self, name):\n" +
      "        return httpx.get_magic_json(name)  # hallucinated API",
    finding:
      "MEDIUM [SLOP-004]: Unnecessary abstraction layer + unknown library method httpx.get_magic_json(). Remove wrapper and use verified httpx.get().json().",
  },
];

export default function HeroDemo() {
  const [activeKey, setActiveKey] = useState("inversion");
  const [paused, setPaused] = useState(false);
  const [swapping, setSwapping] = useState(false);
  const timeoutRef = useRef(null);

  const selectScenario = (nextKey) => {
    if (nextKey === activeKey) return;
    setSwapping(true);
    if (timeoutRef.current) clearTimeout(timeoutRef.current);
    timeoutRef.current = setTimeout(() => {
      setActiveKey(nextKey);
      setSwapping(false);
    }, 150);
  };

  useEffect(() => {
    const reduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (paused || reduced) return undefined;
    const id = setInterval(() => {
      setActiveKey((curr) => {
        const idx = DEMO_SCENARIOS.findIndex((s) => s.key === curr);
        return DEMO_SCENARIOS[(idx + 1) % DEMO_SCENARIOS.length].key;
      });
    }, 4500);
    return () => clearInterval(id);
  }, [paused]);

  useEffect(() => () => timeoutRef.current && clearTimeout(timeoutRef.current), []);

  const current = DEMO_SCENARIOS.find((s) => s.key === activeKey) || DEMO_SCENARIOS[0];

  return (
    <div className="hero-demo reveal is-visible" aria-label="Interactive code review preview">
      <div className="window-chrome">
        <div className="window-dots" aria-hidden="true">
          <span />
          <span />
          <span />
        </div>
        <span className="window-title">{current.title}</span>
        <button
          type="button"
          className="btn-chip"
          aria-pressed={paused}
          onClick={() => setPaused((p) => !p)}
        >
          {paused ? "Play" : "Pause"}
        </button>
      </div>
      <div className="demo-tabs" role="tablist" aria-label="Demo scenarios">
        {DEMO_SCENARIOS.map((s) => (
          <button
            key={s.key}
            type="button"
            className={`demo-tab${s.key === activeKey ? " is-active" : ""}`}
            role="tab"
            aria-selected={s.key === activeKey}
            onClick={() => selectScenario(s.key)}
          >
            {s.label}
          </button>
        ))}
      </div>
      <div
        className={`demo-stage${swapping ? " is-swapping" : ""}`}
        role="tabpanel"
        aria-live="polite"
      >
        <div className="demo-badge-row">
          {current.badges.map((badge) => (
            <span key={badge} className="badge-glow">
              {badge}
            </span>
          ))}
        </div>
        <pre className="demo-code">{current.code}</pre>
        <div className="demo-finding">{current.finding}</div>
      </div>
    </div>
  );
}
