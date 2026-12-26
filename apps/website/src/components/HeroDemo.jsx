import { useEffect, useState } from "react";

const SCENARIOS = [
  {
    key: "inversion",
    num: "01",
    label: "Cross-Model",
    file: "payments/refunds.py",
    meta: "Author: Claude  ->  Reviewer: Gemini",
    lines: [
      { ln: "41", type: "ctx", text: "def refund_order(order_id: str, amount: int):" },
      { ln: "42", type: "ctx", text: "    order = db.get_order(order_id)" },
      { ln: "43", type: "del", text: "    order.status = 'refunded'" },
      { ln: "44", type: "del", text: "    return gateway.refund(order.charge_id, amount)" },
      { ln: "43", type: "add", text: "    with db.transaction():" },
      { ln: "44", type: "add", text: "        locked = db.lock_for_update(order_id)" },
      { ln: "45", type: "add", text: "        return gateway.refund(locked.charge_id, amount, key=order_id)" },
    ],
    severity: "HIGH",
    sevTone: "high",
    cite: "payments/refunds.py:42-44",
    comment:
      "Check-then-act race permits concurrent double refunds. Wrap the status transition in a row lock and pass an idempotency key to the payment gateway.",
  },
  {
    key: "redaction",
    num: "02",
    label: "Pre-Push DLP",
    file: "config/settings.py",
    meta: "Local Hook  ·  Before LLM Upload",
    lines: [
      { ln: "12", type: "ctx", text: "API_HOST = 'internal-billing.local'" },
      { ln: "13", type: "del", text: "WEBHOOK_SECRET = 'whsec_example_local_token_value'" },
      { ln: "14", type: "del", text: "# PROPRIETARY_BEGIN billing_scoring_formula" },
      { ln: "13", type: "add", text: "WEBHOOK_SECRET = '[REDACTED_SECRET_1]'" },
      { ln: "14", type: "add", text: "# [REDACTED_PROPRIETARY_BLOCK_1]" },
    ],
    severity: "LOCAL DLP",
    sevTone: "ok",
    cite: "pre-push hook (workstation)",
    comment:
      "21 named secret patterns and delimited proprietary blocks are replaced on your workstation before generating the compressed Review Packet.",
  },
  {
    key: "mcp",
    num: "03",
    label: "MCP Gate",
    file: "mcp/admin_tools.py",
    meta: "Tier-1 Static  ·  AI-Native Security",
    lines: [
      { ln: "08", type: "del", text: "@mcp.tool(scopes=['*'])" },
      { ln: "09", type: "ctx", text: "def lookup_user(filter_sql: str):" },
      { ln: "10", type: "del", text: "    return db.execute(f'SELECT id FROM users WHERE {filter_sql}')" },
      { ln: "08", type: "add", text: "@mcp.tool(scopes=['users:read'])" },
      { ln: "10", type: "add", text: "    return db.execute('SELECT id FROM users WHERE email = %s', (email,))" },
    ],
    severity: "CRITICAL",
    sevTone: "crit",
    cite: "mcp/admin_tools.py:8-10",
    comment:
      "Overly broad wildcard tool scope combined with string-interpolated SQL sink. Restrict tool scopes and bind query parameters.",
  },
  {
    key: "slop",
    num: "04",
    label: "AI Slop",
    file: "services/profile.py",
    meta: "Hallucination & Complexity Check",
    lines: [
      { ln: "19", type: "del", text: "class UserHttpClientAdapterFactory:" },
      { ln: "20", type: "del", text: "    def fetch(self, url: str):" },
      { ln: "21", type: "del", text: "        return httpx.fetch_json_auto(url)" },
      { ln: "19", type: "add", text: "def fetch_profile(url: str) -> dict:" },
      { ln: "20", type: "add", text: "    return httpx.get(url, timeout=5.0).json()" },
    ],
    severity: "MEDIUM",
    sevTone: "med",
    cite: "services/profile.py:19-21",
    comment:
      "Redundant single-method wrapper and unverified library call (httpx.fetch_json_auto). Simplify to a standard timeout-bounded request.",
  },
];

export default function HeroDemo() {
  const [activeKey, setActiveKey] = useState("inversion");
  const [paused, setPaused] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [cycleTick, setCycleTick] = useState(0);
  const isStopped = paused || hovered;

  const selectScenario = (nextKey) => {
    if (nextKey === activeKey) return;
    setActiveKey(nextKey);
    setCycleTick((t) => t + 1);
  };

  useEffect(() => {
    const reduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (isStopped || reduced) return undefined;
    const id = setInterval(() => {
      setActiveKey((curr) => {
        const idx = SCENARIOS.findIndex((s) => s.key === curr);
        return SCENARIOS[(idx + 1) % SCENARIOS.length].key;
      });
      setCycleTick((t) => t + 1);
    }, 5200);
    return () => clearInterval(id);
  }, [isStopped]);

  const current = SCENARIOS.find((s) => s.key === activeKey) || SCENARIOS[0];

  return (
    <div
      className="pr-frame hero-demo-enter"
      aria-label="Interactive pull request review preview"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
    >
      <div className="pr-tabs" role="tablist" aria-label="Review scenarios">
        {SCENARIOS.map((s) => (
          <button
            key={s.key}
            type="button"
            className={`pr-tab${s.key === activeKey ? " is-active" : ""}`}
            role="tab"
            aria-selected={s.key === activeKey}
            onClick={() => selectScenario(s.key)}
          >
            <span className="pr-tab-num">{s.num}</span>
            {s.label}
          </button>
        ))}
      </div>

      <div className="pr-timer-track" aria-hidden="true">
        <div
          key={`timer-${activeKey}-${cycleTick}`}
          className={`pr-timer-bar${isStopped ? " is-paused" : ""}`}
        />
      </div>

      <div className="pr-filebar">
        <div className="pr-filepath">
          <span className="mono">{current.file}</span>
          <span className="pr-meta">{current.meta}</span>
        </div>
        <button
          type="button"
          className="btn-quiet"
          aria-pressed={paused}
          onClick={() => setPaused((p) => !p)}
        >
          {paused ? "Play" : hovered ? "Paused" : "Pause"}
        </button>
      </div>

      <div key={current.key} className="pr-body panel-swap" role="tabpanel" aria-live="polite">
        <div className="diff-view" role="region" aria-label="Diff preview">
          {current.lines.map((line, i) => (
            <div key={`${current.key}-${i}`} className={`diff-row diff-${line.type} diff-stagger-${Math.min(i, 7)}`}>
              <span className="diff-ln">{line.ln}</span>
              <span className="diff-sig">
                {line.type === "add" ? "+" : line.type === "del" ? "-" : " "}
              </span>
              <span className="diff-code">{line.text}</span>
            </div>
          ))}
        </div>

        <div className="review-thread thread-reveal">
          <div className="thread-head">
            <span className={`sev-tag sev-${current.sevTone}`}>{current.severity}</span>
            <span className="thread-cite mono">{current.cite}</span>
            <span className="thread-bot">codeClap</span>
          </div>
          <p className="thread-body">{current.comment}</p>
        </div>
      </div>
    </div>
  );
}
