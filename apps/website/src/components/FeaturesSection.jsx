import { useEffect, useMemo, useRef, useState } from "react";

const CATEGORIES = [
  { id: "all", label: "All" },
  { id: "ai_review", label: "AI Review" },
  { id: "security", label: "Security" },
  { id: "speed_cost", label: "Speed & Cost" },
  { id: "governance", label: "Governance" },
];

const FEATURES = [
  {
    num: "01",
    category: "ai_review",
    tag: "AI Review",
    title: "Cross-Model Review",
    tagline: "A second model family audits every diff.",
    summary: "Route Claude, GPT, or Gemini diffs to an independent model family.",
    points: [
      "Claude, GPT & Gemini routing",
      "Reduces shared model blind spots",
      "Works in CLI and PR workflows",
    ],
  },
  {
    num: "02",
    category: "security",
    tag: "Security",
    title: "Pre-Push Redaction",
    tagline: "21 secret types masked before upload.",
    summary: "Scrub credentials and marked proprietary blocks locally before push.",
    points: [
      "Runs on macOS & Windows",
      "Withholds PROPRIETARY blocks",
      "Dry-run payload preview",
    ],
  },
  {
    num: "03",
    category: "speed_cost",
    tag: "Speed & Cost",
    title: "AST Compression",
    tagline: "Zero-token checks. Compact model context.",
    summary: "Run static checks locally and send only high-signal signatures.",
    points: [
      "Skips AI on static-only diffs",
      "Keeps signatures & callers",
      "Predictable low token spend",
    ],
  },
  {
    num: "04",
    category: "speed_cost",
    tag: "Speed & Cost",
    title: "Quiet Mode",
    tagline: "Evidence-backed feedback with zero noise.",
    summary: "Cite real lines or callers, collapse nitpicks, and close fixed threads.",
    points: [
      "Strict line & caller citations",
      "Single collapsed nitpick digest",
      "Auto-resolves fixed threads",
    ],
  },
  {
    num: "05",
    category: "security",
    tag: "Security",
    title: "MCP Security",
    tagline: "Guards agent tools and prompt sinks.",
    summary: "Inspect Model Context Protocol configs and AI agent tools on each PR.",
    points: [
      "Flags wildcard tool scopes",
      "Detects prompt-injection sinks",
      "Catches auth & IAP bypasses",
    ],
  },
  {
    num: "06",
    category: "ai_review",
    tag: "AI Review",
    title: "Slop Detection",
    tagline: "Spots bloat, dead code, and bad APIs.",
    summary: "Deterministic AST checks catch maintenance bloat before merge.",
    points: [
      "Zero-LLM static heuristics",
      "Flags unverified library APIs",
      "Finds untested new branches",
    ],
  },
  {
    num: "07",
    category: "governance",
    tag: "Governance",
    title: "Blast-Radius Score",
    tagline: "Know merge risk before you approve.",
    summary: "Score PRs 0–100 from churn history, sensitivity, and caller fan-in.",
    points: [
      "Low, Medium & High risk tiers",
      "Fast-tracks docs & UI updates",
      "Routes auth diffs to seniors",
    ],
  },
  {
    num: "08",
    category: "governance",
    tag: "Governance",
    title: "Team Memory",
    tagline: "Past lessons become guarded repo rules.",
    summary: "Turn incident notes and dismissed comments into reusable checks.",
    points: [
      "Postmortem rule ingestion",
      "Saves repo-level feedback",
      "PromptGuard-screened profiles",
    ],
  },
  {
    num: "09",
    category: "speed_cost",
    tag: "Speed & Cost",
    title: "Verified Auto-Fix",
    tagline: "Syntax-checked patches at batch scale.",
    summary: "Compile-check every generated patch across single and batch PR sweeps.",
    points: [
      "AST & strict JSON dry runs",
      "Up to 500 fixes per sweep",
      "One-click safe suggestions",
    ],
  },
  {
    num: "10",
    category: "governance",
    tag: "Governance",
    title: "Private Adapters",
    tagline: "Tune models safely on your SDKs.",
    summary: "Build DLP-scrubbed Vertex AI adapters with eval gates and rollback.",
    points: [
      "DLP & IP-attested JSONL",
      "Eval-gated model promotion",
      "Instant version rollback",
    ],
  },
  {
    num: "11",
    category: "ai_review",
    tag: "AI Review",
    title: "Contract Guards",
    tagline: "Catches drift, leaks, and debug leftovers.",
    summary: "Protect API contracts, clean layers, and PR scope deterministically.",
    points: [
      "API & schema drift detection",
      "Clean-architecture rules",
      "Sweeps logs & merge markers",
    ],
  },
  {
    num: "12",
    category: "governance",
    tag: "Governance",
    title: "Flat Plans",
    tagline: "One license. Isolated microservices.",
    summary: "Simple Individual and Business plans with zero per-review fees.",
    points: [
      "Business: 1 Admin + 10 users",
      "macOS, Windows & CI included",
      "13 circuit-broken services",
    ],
  },
];

function CategoryIcon({ category }) {
  if (category === "security") {
    return (
      <svg viewBox="0 0 24 24" className="cap-icon-svg" aria-hidden="true">
        <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z" />
        <path d="M9.5 12l1.8 1.8L15 10" />
      </svg>
    );
  }
  if (category === "speed_cost") {
    return (
      <svg viewBox="0 0 24 24" className="cap-icon-svg" aria-hidden="true">
        <path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z" />
      </svg>
    );
  }
  if (category === "governance") {
    return (
      <svg viewBox="0 0 24 24" className="cap-icon-svg" aria-hidden="true">
        <path d="M12 3l9 5-9 5-9-5 9-5z" />
        <path d="M3 13l9 5 9-5" />
        <path d="M3 18l9 5 9-5" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" className="cap-icon-svg" aria-hidden="true">
      <circle cx="8" cy="12" r="4" />
      <circle cx="16" cy="12" r="4" />
    </svg>
  );
}

export default function FeaturesSection() {
  const [activeCategory, setActiveCategory] = useState("all");
  const [activeNum, setActiveNum] = useState("01");
  const [direction, setDirection] = useState("next");
  const progressRef = useRef(null);
  const stageRef = useRef(null);

  const visibleFeatures = useMemo(
    () =>
      activeCategory === "all"
        ? FEATURES
        : FEATURES.filter((item) => item.category === activeCategory),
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
      catId === "all" ? FEATURES : FEATURES.filter((item) => item.category === catId);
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
    if (scroll && stageRef.current) {
      stageRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  };

  const stepFeature = (delta) => {
    const len = visibleFeatures.length;
    const nextIdx = (activeIndex + delta + len) % len;
    setDirection(delta >= 0 ? "next" : "prev");
    setActiveNum(visibleFeatures[nextIdx].num);
  };

  const handleKeyDown = (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      e.preventDefault();
      stepFeature(1);
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      e.preventDefault();
      stepFeature(-1);
    }
  };

  const motionClass = direction === "prev" ? "cap-swap-prev" : "cap-swap-next";

  return (
    <section id="capabilities" className="section">
      <div className="container">
        <div className="cap-head reveal">
          <div className="section-head left cap-head-copy">
            <span className="eyebrow-mono">Capabilities</span>
            <h2>Review smarter. Ship cleaner.</h2>
            <p>Twelve built-in capabilities for safer, faster pull requests.</p>
          </div>

          <div className="cap-filter-bar" role="tablist" aria-label="Filter capabilities">
            {CATEGORIES.map((cat) => {
              const count =
                cat.id === "all"
                  ? FEATURES.length
                  : FEATURES.filter((item) => item.category === cat.id).length;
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

        <div ref={stageRef} className="cap-stage reveal reveal-delay-1">
          <div
            className="cap-rail"
            role="tablist"
            aria-label="Capabilities list"
            onKeyDown={handleKeyDown}
          >
            {visibleFeatures.map((item, idx) => {
              const isActive = item.num === current.num;
              return (
                <button
                  key={item.num}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  className={`cap-rail-item cap-rail-stagger-${Math.min(idx, 11)}${
                    isActive ? " is-active" : ""
                  }`}
                  onClick={() => selectFeature(item.num)}
                >
                  <span className="cap-rail-num mono">{item.num}</span>
                  <span className="cap-rail-title">{item.title}</span>
                  <span className="cap-rail-arrow" aria-hidden="true">
                    →
                  </span>
                </button>
              );
            })}
          </div>

          <div className="cap-spotlight-shell">
            <div className="cap-progress-track" aria-hidden="true">
              <div ref={progressRef} className="cap-progress-bar" />
            </div>

            <article
              key={`${activeCategory}-${current.num}`}
              className={`cap-spotlight ${motionClass}`}
              role="tabpanel"
              aria-live="polite"
            >
              <span className="cap-watermark mono" aria-hidden="true">
                {current.num}
              </span>

              <div className="cap-spotlight-top">
                <div className="cap-badge">
                  <span className="cap-icon-box">
                    <CategoryIcon category={current.category} />
                  </span>
                  <span className="mono">{current.tag}</span>
                </div>

                <div className="cap-stepper">
                  <span className="cap-step-count mono">
                    {String(activeIndex + 1).padStart(2, "0")} /{" "}
                    {String(visibleFeatures.length).padStart(2, "0")}
                  </span>
                  <button
                    type="button"
                    className="btn-quiet cap-step-btn"
                    onClick={() => stepFeature(-1)}
                    aria-label="Previous capability"
                  >
                    ←
                  </button>
                  <button
                    type="button"
                    className="btn-quiet cap-step-btn"
                    onClick={() => stepFeature(1)}
                    aria-label="Next capability"
                  >
                    →
                  </button>
                </div>
              </div>

              <div className="cap-spotlight-body">
                <h3>{current.title}</h3>
                <p className="cap-spotlight-tagline">{current.tagline}</p>
                <p className="cap-spotlight-summary">{current.summary}</p>
              </div>

              <ul className="cap-chips">
                {current.points.map((pt, idx) => (
                  <li key={pt} className={`cap-chip cap-point-stagger-${idx}`}>
                    <span className="cap-chip-dot" aria-hidden="true" />
                    {pt}
                  </li>
                ))}
              </ul>
            </article>
          </div>
        </div>

        <div className="cap-index-grid reveal reveal-delay-2" aria-label="All capabilities">
          {FEATURES.map((item) => {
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
                <div className="cap-index-head">
                  <span className="cap-index-icon">
                    <CategoryIcon category={item.category} />
                  </span>
                  <span className="mono cap-index-num">{item.num}</span>
                </div>
                <strong>{item.title}</strong>
                <span>{item.tagline}</span>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
}
