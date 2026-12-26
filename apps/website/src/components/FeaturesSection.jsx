import { useEffect, useMemo, useRef, useState } from "react";

const CATEGORIES = [
  { id: "all", label: "All" },
  { id: "ai_review", label: "AI Review" },
  { id: "security", label: "Security" },
  { id: "speed_cost", label: "Speed & Cost" },
  { id: "governance", label: "Governance" },
];

const UNIQUE_FEATURES = [
  {
    num: "01",
    category: "ai_review",
    tag: "AI Review",
    title: "Cross-Model Inversion",
    short: "Different model family reviews AI-authored code.",
    summary:
      "Routes diffs written by Claude, GPT, or Gemini to an independent model family so one model never grades its own blind spots.",
    points: [
      "Explicit author-model selector with automatic cross-family routing",
      "Unified allowlisted registry for Gemini, GPT, and Claude",
      "Consistent behavior across local CLI dry runs and PR bots",
    ],
    baseline: "Single default model per PR; shared blind spots go unchallenged.",
    codeclap: "Independent model family audits edge cases and hidden logic flaws.",
  },
  {
    num: "02",
    category: "security",
    tag: "Security",
    title: "Local Pre-Push Redaction",
    short: "Masks 21 secret types before code leaves your laptop.",
    summary:
      "Runs on macOS or Windows before git push, redacting credentials and marked proprietary blocks prior to remote upload or LLM calls.",
    points: [
      "21 named secret types, entropy checks, and PII detection",
      "Withholds PROPRIETARY_BEGIN..END blocks on the workstation",
      "Dry-run flag previews the exact outbound payload first",
    ],
    baseline: "Scans secrets in cloud PR pipelines or git history after push.",
    codeclap: "Redacts secrets and proprietary blocks locally before push.",
  },
  {
    num: "03",
    category: "speed_cost",
    tag: "Speed & Cost",
    title: "Tier-1 AST Compression",
    short: "Zero-token checks plus compact AST Review Packets.",
    summary:
      "Deterministic static checks run first at zero token cost; boilerplate bodies are stripped while signatures and callers stay intact.",
    points: [
      "Skips LLM calls completely on deterministic-only diffs",
      "Preserves AST signatures, docstrings, imports, and callers",
      "Cuts token spend on high-churn repositories and BYOK keys",
    ],
    baseline: "Forwards broad raw diffs to metered inference on every run.",
    codeclap: "Resolves deterministic checks locally; LLMs focus on logic.",
  },
  {
    num: "04",
    category: "speed_cost",
    tag: "Speed & Cost",
    title: "Evidence Gate & Quiet Mode",
    short: "Zero speculative comments; fixed threads auto-close.",
    summary:
      "Drops findings that fail to cite a line, hunk, or inspected caller, collapses minor nitpicks, and closes resolved threads on re-push.",
    points: [
      "Requires concrete line, hunk, or caller evidence per comment",
      "Bundles minor style notes into one collapsed digest",
      "Automatically resolves addressed findings on follow-up commits",
    ],
    baseline: "Configurable PR chatter without mandatory caller citations.",
    codeclap: "Evidence-backed feedback with digest mode and auto-resolve.",
  },
  {
    num: "05",
    category: "security",
    tag: "Security",
    title: "MCP & Agentic Security",
    short: "Catches wildcard tool scopes and prompt-injection sinks.",
    summary:
      "Purpose-built security gate for Model Context Protocol servers and AI agent tools beyond traditional SAST or web pentest rules.",
    points: [
      "Flags wildcard scopes (*, fs:*, shell:*) and auto-approved tools",
      "Detects prompt-injection sinks and agent-tool SSRF paths",
      "Blocks auth and IAP bypass patterns in configuration diffs",
    ],
    baseline: "Classic SAST, SCA, IaC, and web pentest rules.",
    codeclap: "Dedicated MCP tool-scope, prompt-injection, and IAP checks.",
  },
  {
    num: "06",
    category: "ai_review",
    tag: "AI Review",
    title: "AI Slop & API Hallucinations",
    short: "Flags bloat, unverified APIs, and untested branches.",
    summary:
      "Zero-LLM-cost AST and heuristic detector catching agent-generated maintenance bloat before it enters the main branch.",
    points: [
      "Finds dead code, redundant abstractions, and duplicated logic",
      "Flags deprecated or unverified library API calls early",
      "Highlights newly introduced branches missing edge-case tests",
    ],
    baseline: "General smells and dead-code checks without branch slop scoring.",
    codeclap: "Built-in checks for agent bloat, fake APIs, and branch tests.",
  },
  {
    num: "07",
    category: "governance",
    tag: "Governance",
    title: "Blast-Radius Risk Routing",
    short: "0–100 merge risk score from churn and caller fan-in.",
    summary:
      "Combines sensitivity tiers (auth, payments, IaC), git churn hotspots, and import fan-in to answer whether a PR should merge now.",
    points: [
      "Ranks every PR Low, Medium, or High (0–100 risk score)",
      "Fast-tracks low-risk docs and UI updates automatically",
      "Routes auth, billing, and migration edits to senior reviewers",
    ],
    baseline: "Per-PR severity findings without cross-file blast-radius routing.",
    codeclap: "Scores downstream impact and recommends reviewer tier.",
  },
  {
    num: "08",
    category: "governance",
    tag: "Governance",
    title: "Postmortem Rules & PromptGuard",
    short: "Turns outage lessons into guarded repo-level rules.",
    summary:
      "Ingests past incident postmortems and dismissed PR replies as persistent rules, while screening custom prompt profiles for injection.",
    points: [
      "Converts incident notes into reusable repository guardrails",
      "Auto-saves team feedback across future pull requests",
      "Validates org and repo prompt profiles through PromptGuard",
    ],
    baseline: "Custom prompts and PR learnings without injection screening.",
    codeclap: "Structured postmortem memory plus PromptGuard validation.",
  },
  {
    num: "09",
    category: "speed_cost",
    tag: "Speed & Cost",
    title: "AST-Verified Batch Auto-Fix",
    short: "Syntax-checked fixes up to 500 findings per sweep.",
    summary:
      "Deterministic AST compilation and strict JSON validation run on every patch before proposing single PRs or large multi-file cleanups.",
    points: [
      "Blocks broken syntax via AST compile and strict JSON dry runs",
      "Plans batch sweeps up to 500 findings across 100 files",
      "Keeps one-click committable suggestions breakout-safe",
    ],
    baseline: "Automated fixes focused mainly on individual findings or CVEs.",
    codeclap: "AST-verified patches scaling to 500-finding batch sweeps.",
  },
  {
    num: "10",
    category: "governance",
    tag: "Governance",
    title: "Private Vertex AI Adapters",
    short: "Eval-gated tuning on internal SDKs with rollback.",
    summary:
      "Builds DLP-scrubbed, prompt-guarded, IP-attested JSONL datasets for Vertex AI Model Garden tuning with strict promotion gates.",
    points: [
      "Scrubs secrets and checks IP attestation before dataset export",
      "Requires passing evaluation metrics before adapter promotion",
      "Supports instant registry rollback without downtime",
    ],
    baseline: "Vendor-managed models tuned via custom prompt text.",
    codeclap: "Private, eval-gated enterprise adapters with rollback.",
  },
  {
    num: "11",
    category: "ai_review",
    tag: "AI Review",
    title: "Contract, Arch & Intent Guards",
    short: "Detects API drift, layer leaks, and debug leftovers.",
    summary:
      "Guards backward compatibility, clean-architecture boundaries, stated PR scope, and stray debug artifacts deterministically on each diff.",
    points: [
      "Flags breaking API contracts and risky DB migration drift",
      "Enforces repository clean-architecture import boundaries",
      "Sweeps console.log, breakpoint(), and conflict markers",
    ],
    baseline: "General quality, security, and IaC checks on changed files.",
    codeclap: "Built-in contract drift, arch boundary, and artifact guards.",
  },
  {
    num: "12",
    category: "governance",
    tag: "Governance",
    title: "Flat Pricing & Fault Isolation",
    short: "Unified OS license on 13 circuit-broken services.",
    summary:
      "Replaces per-developer modular add-ons with flat team pricing, one macOS + Windows + CI license, and isolated microservices.",
    points: [
      "Zero per-file or re-review fees; 7-day trial on every plan",
      "One subscription covers macOS, Windows, and CI workflows",
      "13 fault-isolated services behind circuit breakers; VPC ready",
    ],
    baseline: "Modular per-developer tiers splitting review and security.",
    codeclap: "Flat team pricing, unified OS license, isolated mesh.",
  },
];

export default function FeaturesSection() {
  const [activeCategory, setActiveCategory] = useState("all");
  const [activeNum, setActiveNum] = useState("01");
  const [direction, setDirection] = useState("next");
  const progressRef = useRef(null);
  const showcaseRef = useRef(null);

  const visibleFeatures = useMemo(
    () =>
      activeCategory === "all"
        ? UNIQUE_FEATURES
        : UNIQUE_FEATURES.filter((item) => item.category === activeCategory),
    [activeCategory]
  );

  const activeIndex = Math.max(
    0,
    visibleFeatures.findIndex((item) => item.num === activeNum)
  );
  const current = visibleFeatures[activeIndex] || visibleFeatures[0];

  useEffect(() => {
    if (!progressRef.current) return;
    const ratio = (activeIndex + 1) / Math.max(1, visibleFeatures.length);
    progressRef.current.style.transform = `scaleX(${ratio.toFixed(4)})`;
  }, [activeIndex, visibleFeatures.length]);

  const handleCategoryChange = (catId) => {
    if (catId === activeCategory) return;
    const nextList =
      catId === "all"
        ? UNIQUE_FEATURES
        : UNIQUE_FEATURES.filter((item) => item.category === catId);
    setDirection("next");
    setActiveCategory(catId);
    if (!nextList.some((item) => item.num === activeNum)) {
      setActiveNum(nextList[0].num);
    }
  };

  const selectFeature = (num, { scroll = false } = {}) => {
    const targetIdx = visibleFeatures.findIndex((item) => item.num === num);
    if (targetIdx === -1) {
      setActiveCategory("all");
      setDirection("next");
      setActiveNum(num);
    } else {
      setDirection(targetIdx >= activeIndex ? "next" : "prev");
      setActiveNum(num);
    }
    if (scroll && showcaseRef.current) {
      showcaseRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  };

  const stepFeature = (delta) => {
    const len = visibleFeatures.length;
    const nextIdx = (activeIndex + delta + len) % len;
    setDirection(delta >= 0 ? "next" : "prev");
    setActiveNum(visibleFeatures[nextIdx].num);
  };

  const handleRailKeyDown = (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      e.preventDefault();
      stepFeature(1);
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      e.preventDefault();
      stepFeature(-1);
    }
  };

  const panelMotionClass = direction === "prev" ? "cap-swap-prev" : "cap-swap-next";

  return (
    <section id="capabilities" className="section">
      <div className="container">
        <div className="cap-head reveal">
          <div className="section-head left cap-head-copy">
            <span className="eyebrow-mono">Why codeClap</span>
            <h2>Twelve advantages over CodeAnt AI &amp; similar tools.</h2>
            <p>
              Strictly what differs in architecture, privacy, signal quality, and pricing—stated
              plainly with zero filler.
            </p>
          </div>

          <div className="cap-filter-bar" role="tablist" aria-label="Filter unique capabilities">
            {CATEGORIES.map((cat) => {
              const count =
                cat.id === "all"
                  ? UNIQUE_FEATURES.length
                  : UNIQUE_FEATURES.filter((item) => item.category === cat.id).length;
              const isSelected = activeCategory === cat.id;
              return (
                <button
                  key={cat.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  className={`cap-filter-btn${isSelected ? " is-active" : ""}`}
                  onClick={() => handleCategoryChange(cat.id)}
                >
                  <span>{cat.label}</span>
                  <span className="cap-filter-count mono">{count}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div ref={showcaseRef} className="showcase-grid cap-showcase reveal reveal-delay-1">
          <div
            className="showcase-rail cap-rail"
            role="tablist"
            aria-label="Unique capabilities list"
            onKeyDown={handleRailKeyDown}
          >
            {visibleFeatures.map((item, idx) => {
              const isActive = item.num === current.num;
              return (
                <button
                  key={item.num}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  className={`rail-item cap-rail-item cap-rail-stagger-${Math.min(idx, 11)}${
                    isActive ? " is-active" : ""
                  }`}
                  onClick={() => selectFeature(item.num)}
                >
                  <span className="rail-num mono">{item.num}</span>
                  <span className="rail-label">
                    <strong>{item.title}</strong>
                    <small>{item.tag}</small>
                  </span>
                </button>
              );
            })}
          </div>

          <div className="cap-panel-shell">
            <div className="cap-progress-track" aria-hidden="true">
              <div ref={progressRef} className="cap-progress-bar" />
            </div>

            <article
              key={`${activeCategory}-${current.num}`}
              className={`showcase-panel ${panelMotionClass}`}
              role="tabpanel"
              aria-live="polite"
            >
              <div className="cap-panel-top">
                <div className="panel-kicker mono">
                  {current.num} / {current.tag}
                </div>
                <div className="cap-stepper">
                  <span className="cap-step-count mono">
                    {String(activeIndex + 1).padStart(2, "0")} /{" "}
                    {String(visibleFeatures.length).padStart(2, "0")}
                  </span>
                  <button
                    type="button"
                    className="btn-chip cap-step-btn"
                    onClick={() => stepFeature(-1)}
                    aria-label="Previous unique feature"
                  >
                    ← Prev
                  </button>
                  <button
                    type="button"
                    className="btn-chip cap-step-btn"
                    onClick={() => stepFeature(1)}
                    aria-label="Next unique feature"
                  >
                    Next →
                  </button>
                </div>
              </div>

              <h3>{current.title}</h3>
              <p className="panel-summary">{current.summary}</p>

              <ul className="panel-list cap-points">
                {current.points.map((pt, idx) => (
                  <li key={pt} className={`cap-point-item cap-point-stagger-${idx}`}>
                    {pt}
                  </li>
                ))}
              </ul>

              <div className="contrast-grid cap-contrast">
                <div className="contrast-cell">
                  <span className="contrast-label">CodeAnt AI &amp; similar bots</span>
                  <p>{current.baseline}</p>
                </div>
                <div className="contrast-cell is-codeclap">
                  <span className="contrast-label">codeClap</span>
                  <p>{current.codeclap}</p>
                </div>
              </div>
            </article>
          </div>
        </div>

        <div className="cap-index-grid reveal reveal-delay-2" aria-label="All 12 unique features">
          {UNIQUE_FEATURES.map((item) => {
            const isSelected = item.num === current.num;
            const inFilter = activeCategory === "all" || item.category === activeCategory;
            return (
              <button
                key={item.num}
                type="button"
                aria-pressed={isSelected}
                className={`cap-index-card${isSelected ? " is-active" : ""}${
                  !inFilter ? " is-dimmed" : ""
                }`}
                onClick={() => selectFeature(item.num, { scroll: true })}
              >
                <div className="cap-index-meta mono">
                  <span>{item.num}</span>
                  <span>{item.tag}</span>
                </div>
                <strong>{item.title}</strong>
                <span>{item.short}</span>
              </button>
            );
          })}
        </div>

        <p className="fine-print left">
          Parity capabilities (GitHub/GitLab/Bitbucket/Azure DevOps, PR summaries, chat, SAST, SCA,
          IaC, Jira scope, IDE plugins) are intentionally omitted above to focus on architectural
          differences. Competitor notes reflect publicly documented defaults.
        </p>
      </div>
    </section>
  );
}
