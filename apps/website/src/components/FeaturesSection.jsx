import { useState } from "react";

const DIFFERENTIATORS = [
  {
    num: "01",
    tag: "Anti-Echo-Chamber",
    title: "Cross-Model Review",
    summary:
      "When the same model writes and reviews a pull request, it tends to repeat the same blind spots. Toggle model inversion to route Claude-authored diffs to Gemini or GPT, and vice versa.",
    points: [
      "Explicit author-model selector with automatic cross-family routing",
      "Supports Gemini, GPT, and Claude behind one provider registry",
      "Works identically in local CLI dry runs and PR bot workflows",
    ],
    baselineLabel: "Single-model reviewers",
    baseline: "One vendor model writes and grades its own assumptions.",
    sarathi: "Independent model family challenges edge cases and hidden logic flaws.",
  },
  {
    num: "02",
    tag: "Client-Side DLP",
    title: "Local Pre-Push Redaction",
    summary:
      "Most PR bots inspect code only after secrets have already hit remote Git hosting and cloud LLMs. The pre-push hook scans locally on macOS or Windows and masks credentials before upload.",
    points: [
      "Masks 15+ credential classes including API keys, private keys, and tokens",
      "Honors PROPRIETARY_BEGIN..END markers to withhold sensitive blocks",
      "Dry-run payload flag lets developers inspect exactly what would leave the machine",
    ],
    baselineLabel: "Cloud-only PR bots",
    baseline: "Secrets are scanned after code is pushed to remote infrastructure.",
    sarathi: "Credentials and marked proprietary code are redacted on your workstation first.",
  },
  {
    num: "03",
    tag: "Cost & Speed",
    title: "Tier-1 AST Pass & Compressed Packets",
    summary:
      "Spending LLM tokens on unused imports, formatting, or known static findings inflates bills. Deterministic checks run first at zero token cost, followed by an AST-compressed Review Packet.",
    points: [
      "Deterministic SAST, dependency, architecture, and schema checks run before AI calls",
      "Strips boilerplate bodies while preserving signatures, docstrings, imports, and callers",
      "Predictable BYOK and flat-seat cost profile even on high-churn repositories",
    ],
    baselineLabel: "Full-diff LLM forwarding",
    baseline: "Sends raw boilerplate and trivial lint issues to metered model calls.",
    sarathi: "Deterministic checks resolve basics locally; LLMs focus strictly on logic and risk.",
  },
  {
    num: "04",
    tag: "Signal Quality",
    title: "Evidence Gate & Quiet Mode",
    summary:
      "Teams mute noisy reviewers quickly. Code Sarathi drops speculative comments that fail to cite a concrete line, hunk, or caller, bundles minor nitpicks into one digest, and auto-resolves fixed threads.",
    points: [
      "Findings require verifiable line, hunk, or inspected caller citations",
      "Low-severity style notes collapse into a single summary comment",
      "Re-runs detect resolved issues on follow-up commits and close them automatically",
    ],
    baselineLabel: "Unbounded inline chatter",
    baseline: "Posts dozens of speculative style comments on every commit push.",
    sarathi: "Evidence-backed findings only, with collapsed nitpicks and auto-resolution.",
  },
  {
    num: "05",
    tag: "AI-Native Security",
    title: "AI Slop & MCP Security Checks",
    summary:
      "Agent-generated PRs and Model Context Protocol servers introduce failure modes traditional SAST rules miss. Built-in detectors check maintainability slop alongside prompt-injection and tool-scope exposure.",
    points: [
      "Flags dead code, redundant abstractions, duplicated logic, and unverified API calls",
      "Highlights newly introduced branches that lack corresponding unit tests",
      "Audits MCP tool decorators for wildcard scopes, prompt sinks, and auth bypass gaps",
    ],
    baselineLabel: "Traditional SAST",
    baseline: "Matches legacy syntax patterns without MCP or hallucination heuristics.",
    sarathi: "Covers both classic OWASP risks and agentic/MCP attack surfaces.",
  },
  {
    num: "06",
    tag: "Merge Governance",
    title: "Blast-Radius & Postmortem Rules",
    summary:
      "A clean diff can still break downstream callers. Code Sarathi pairs git churn history with caller graphs to rank PR risk (Low, Medium, High) and stores incident notes as persistent repository rules.",
    points: [
      "Identifies high-churn files and wide downstream fan-out before merge",
      "Classifies sensitive auth, billing, and gateway changes for senior review",
      "Turns past outage postmortems and dismissed PR notes into reusable repo guidance",
    ],
    baselineLabel: "Stateless per-PR diffs",
    baseline: "Treats every changed file with equal risk and forgets past outages.",
    sarathi: "Weights merge risk by blast radius and retains team-specific lessons.",
  },
];

export default function FeaturesSection() {
  const [activeIdx, setActiveIdx] = useState(0);
  const current = DIFFERENTIATORS[activeIdx] || DIFFERENTIATORS[0];

  return (
    <section id="capabilities" className="section">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Core Differentiators</span>
          <h2>Six capabilities built for modern engineering review.</h2>
          <p>
            Focused strictly on what reduces blind spots, secret exposure, noise, and agent-code
            risk—without bloated feature lists.
          </p>
        </div>

        <div className="showcase-grid reveal reveal-delay-1">
          <div className="showcase-rail" role="tablist" aria-label="Core capabilities">
            {DIFFERENTIATORS.map((item, idx) => (
              <button
                key={item.num}
                type="button"
                role="tab"
                aria-selected={idx === activeIdx}
                className={`rail-item${idx === activeIdx ? " is-active" : ""}`}
                onClick={() => setActiveIdx(idx)}
              >
                <span className="rail-num mono">{item.num}</span>
                <span className="rail-label">
                  <strong>{item.title}</strong>
                  <small>{item.tag}</small>
                </span>
              </button>
            ))}
          </div>

          <article
            key={current.num}
            className="showcase-panel panel-swap"
            role="tabpanel"
            aria-live="polite"
          >
            <div className="panel-kicker mono">
              {current.num} / {current.tag}
            </div>
            <h3>{current.title}</h3>
            <p className="panel-summary">{current.summary}</p>

            <ul className="panel-list">
              {current.points.map((pt) => (
                <li key={pt}>{pt}</li>
              ))}
            </ul>

            <div className="contrast-grid">
              <div className="contrast-cell">
                <span className="contrast-label">{current.baselineLabel}</span>
                <p>{current.baseline}</p>
              </div>
              <div className="contrast-cell is-sarathi">
                <span className="contrast-label">Code Sarathi</span>
                <p>{current.sarathi}</p>
              </div>
            </div>
          </article>
        </div>
      </div>
    </section>
  );
}
