import { useState } from "react";

const FILTERS = [
  { id: "all", label: "All Features" },
  { id: "developers", label: "For Developers" },
  { id: "enterprise", label: "For Enterprise" },
  { id: "architecture", label: "Architecture & Ops" },
];

export default function FeaturesSection({ features = [] }) {
  const [activeFilter, setActiveFilter] = useState("all");
  const visible = features.filter((f) => activeFilter === "all" || f.group === activeFilter);

  return (
    <section id="features" className="section">
      <div className="container">
        <div className="section-head reveal">
          <span className="section-kicker">Platform Capabilities</span>
          <h2>Built to win developers and protect enterprises.</h2>
          <p>
            Switch perspectives to explore viral developer speed, high-trust enterprise governance,
            and production microservices architecture.
          </p>
        </div>

        <div className="filter-bar reveal" role="tablist" aria-label="Feature categories">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              className={`filter-pill${activeFilter === f.id ? " is-active" : ""}`}
              role="tab"
              aria-selected={activeFilter === f.id}
              onClick={() => setActiveFilter(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="features-grid reveal">
          {visible.map((feat) => (
            <article key={feat.title} className="feature-card">
              <span className="feature-tag">{feat.tag}</span>
              <h3>{feat.title}</h3>
              <p>{feat.summary}</p>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
