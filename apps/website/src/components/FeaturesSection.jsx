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
    summary: "Flat Individual and Business plans with no per-review fees from codeClap.",
    points: [
      "Business: $160 · 10 users (incl. admin)",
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

const AUTO_CYCLE_MS = 5200;

export default function FeaturesSection() {
  const [activeCategory, setActiveCategory] = useState("all");
  const [activeNum, setActiveNum] = useState("01");
  const [paused, setPaused] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [cycleTick, setCycleTick] = useState(0);
  const tabsRef = useRef(null);
  const isStopped = paused || hovered || focused;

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

  // Smoothly auto-advance through visible capabilities; pauses on hover, focus, Pause, or reduced motion.
  useEffect(() => {
    const reduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (isStopped || reduced || visibleFeatures.length <= 1) return undefined;
    const id = window.setTimeout(() => {
      const nextIdx = (activeIndex + 1) % visibleFeatures.length;
      setActiveNum(visibleFeatures[nextIdx].num);
      setCycleTick((t) => t + 1);
    }, AUTO_CYCLE_MS);
    return () => window.clearTimeout(id);
  }, [isStopped, activeIndex, visibleFeatures, cycleTick]);

  // Keep active tab visible inside the horizontal tab bar without scrolling the page.
  useEffect(() => {
    const bar = tabsRef.current;
    if (!bar) return;
    const activeEl = bar.querySelector(".pr-tab.is-active");
    if (!activeEl) return;
    const elLeft = activeEl.offsetLeft;
    const elRight = elLeft + activeEl.offsetWidth;
    if (elLeft < bar.scrollLeft) {
      bar.scrollTo({ left: Math.max(0, elLeft - 16), behavior: "smooth" });
    } else if (elRight > bar.scrollLeft + bar.clientWidth) {
      bar.scrollTo({ left: elRight - bar.clientWidth + 16, behavior: "smooth" });
    }
  }, [current.num, activeCategory]);

  const handleCategoryChange = (catId) => {
    if (catId === activeCategory) return;
    const nextList =
      catId === "all" ? FEATURES : FEATURES.filter((item) => item.category === catId);
    setActiveCategory(catId);
    if (!nextList.some((item) => item.num === activeNum)) {
      setActiveNum(nextList[0].num);
    }
    setCycleTick((t) => t + 1);
  };

  const selectFeature = (num) => {
    if (num === current.num) return;
    setActiveNum(num);
    setCycleTick((t) => t + 1);
  };

  const stepFeature = (delta) => {
    const len = visibleFeatures.length;
    const nextIdx = (activeIndex + delta + len) % len;
    setActiveNum(visibleFeatures[nextIdx].num);
    setCycleTick((t) => t + 1);
  };

  const handleKeyDown = (e) => {
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      e.preventDefault();
      stepFeature(1);
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      e.preventDefault();
      stepFeature(-1);
    }
  };

  const previewLines = [
    { ln: "01", type: "ctx", text: `${current.title} — ${current.tagline}` },
    ...current.points.map((pt, idx) => ({
      ln: String(idx + 2).padStart(2, "0"),
      type: "add",
      text: pt,
    })),
  ];

  const sevTone =
    current.category === "security"
      ? "ok"
      : current.category === "governance"
        ? "high"
        : "med";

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

        <div
          className="pr-frame cap-frame reveal reveal-delay-1"
          aria-label="Interactive capabilities preview"
          onMouseEnter={() => setHovered(true)}
          onMouseLeave={() => {
            setHovered(false);
            setCycleTick((t) => t + 1);
          }}
          onFocus={() => setFocused(true)}
          onBlur={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget)) {
              setFocused(false);
              setCycleTick((t) => t + 1);
            }
          }}
        >
          <div
            ref={tabsRef}
            className="pr-tabs cap-tabs"
            role="tablist"
            aria-label="Capabilities list"
            onKeyDown={handleKeyDown}
          >
            {visibleFeatures.map((item) => {
              const isActive = item.num === current.num;
              return (
                <button
                  key={item.num}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  className={`pr-tab${isActive ? " is-active" : ""}`}
                  onClick={() => selectFeature(item.num)}
                >
                  <span className="pr-tab-num">{item.num}</span>
                  {item.title}
                </button>
              );
            })}
          </div>

          <div className="pr-timer-track" aria-hidden="true">
            <div
              key={`cap-timer-${activeCategory}-${current.num}-${cycleTick}`}
              className={`pr-timer-bar${isStopped ? " is-paused" : ""}`}
            />
          </div>

          <div className="pr-filebar">
            <div className="pr-filepath cap-filemeta">
              <span className="cap-icon-box">
                <CategoryIcon category={current.category} />
              </span>
              <span className="mono">{current.title}</span>
              <span className="pr-meta">{current.tag}</span>
            </div>
            <div className="cap-stepper">
              <span className="cap-step-count mono">
                {String(activeIndex + 1).padStart(2, "0")} /{" "}
                {String(visibleFeatures.length).padStart(2, "0")}
              </span>
              <button
                type="button"
                className="btn-quiet cap-play-btn"
                aria-pressed={paused}
                onClick={() => {
                  setPaused((p) => !p);
                  setCycleTick((t) => t + 1);
                }}
              >
                {paused ? "Play" : hovered || focused ? "Paused" : "Pause"}
              </button>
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

          <div
            key={`${activeCategory}-${current.num}`}
            className="pr-body panel-swap"
            role="tabpanel"
            aria-live={isStopped ? "polite" : "off"}
          >
            <div className="diff-view cap-lines" role="region" aria-label={current.title}>
              {previewLines.map((line, idx) => (
                <div
                  key={`${current.num}-${idx}`}
                  className={`diff-row cap-line-row diff-${line.type} diff-stagger-${Math.min(idx, 7)}`}
                >
                  <span className="diff-ln">{line.ln}</span>
                  <span className="diff-sig">{line.type === "add" ? "+" : " "}</span>
                  <span className="diff-code cap-line-text">{line.text}</span>
                </div>
              ))}
            </div>

            <div className="review-thread thread-reveal cap-thread">
              <div className="thread-head">
                <span className={`sev-tag sev-${sevTone}`}>{current.tag.toUpperCase()}</span>
                <span className="thread-cite mono">
                  #{current.num} · {current.title}
                </span>
                <span className="thread-bot">codeClap</span>
              </div>
              <p className="thread-body">{current.summary}</p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
