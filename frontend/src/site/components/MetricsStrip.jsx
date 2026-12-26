import { useEffect, useRef, useState } from "react";

const METRICS = [
  { target: 34, suffix: "", label: "Countries with local currency & tax" },
  { target: 15, suffix: "+", label: "Secret patterns masked pre-LLM" },
  { target: 9, suffix: "", label: "Fault-isolated microservices" },
  { target: 0, suffix: "", label: "Per-file or re-review penalty fees" },
];

export default function MetricsStrip() {
  const stripRef = useRef(null);
  const [values, setValues] = useState(METRICS.map((m) => m.target));

  useEffect(() => {
    const node = stripRef.current;
    const reduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!node || !("IntersectionObserver" in window) || reduced) return undefined;

    let rafId = null;
    const obs = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        const start = performance.now();
        const dur = 850;
        const tick = (now) => {
          const progress = Math.min(1, (now - start) / dur);
          const eased = 1 - (1 - progress) ** 3;
          setValues(METRICS.map((m) => Math.round(m.target * eased)));
          if (progress < 1) rafId = requestAnimationFrame(tick);
        };
        rafId = requestAnimationFrame(tick);
        obs.disconnect();
      },
      { threshold: 0.2 }
    );
    obs.observe(node);
    return () => {
      obs.disconnect();
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, []);

  return (
    <div ref={stripRef} className="container metrics-strip reveal">
      {METRICS.map((metric, idx) => (
        <div key={metric.label} className="metric-card">
          <div className="metric-value">
            {values[idx]}
            {metric.suffix}
          </div>
          <div className="metric-label">{metric.label}</div>
        </div>
      ))}
    </div>
  );
}
