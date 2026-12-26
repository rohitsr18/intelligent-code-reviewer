import { useState } from "react";

function fmtPct(val) {
  if (typeof val !== "number" || !Number.isFinite(val)) return "—";
  return `${val.toFixed(1)}%`;
}

function realWorldBadge(status, minSamples) {
  if (status === "measured") return { label: "Live PR Data", cls: "status-active" };
  if (status === "low_confidence") {
    return { label: `Low Sample (<${minSamples})`, cls: "status-trialing" };
  }
  return { label: "Collecting Data", cls: "status-pending" };
}

export default function QualityScoresSection({ scores, error }) {
  const [rwWindow, setRwWindow] = useState("all");
  const categories = Array.isArray(scores?.categories) ? scores.categories : [];
  const hasLiveData = Boolean(scores?.available && categories.length > 0 && scores?.calculated_at);
  const realWorld = scores?.real_world || null;
  const rwCats =
    rwWindow === "30d" && Array.isArray(realWorld?.rolling_30d)
      ? realWorld.rolling_30d
      : Array.isArray(realWorld?.categories)
        ? realWorld.categories
        : [];
  const rwTotal =
    rwWindow === "30d"
      ? Number(realWorld?.total_labeled_30d || 0)
      : Number(realWorld?.total_labeled || 0);
  const rwMin = Number(realWorld?.min_sample_threshold || 20);
  const history = Array.isArray(scores?.history) ? scores.history.slice(-14).reverse() : [];

  return (
    <section id="quality-scores" className="section section-subtle">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Live Nightly Evaluation</span>
          <h2>Full-pipeline F1 &amp; Recall — benchmarked nightly.</h2>
          <p>
            Every night after 12:00 AM, CodeClap runs all 12 deterministic analyzers across
            Security, Logging, Testing, and Architecture &amp; Quality. End-to-end customer PR
            outcomes (including LLM &amp; cross-model reviews) are tracked separately below.
          </p>
        </div>

        {hasLiveData ? (
          <>
            <div className="qs-meta-bar mono reveal reveal-delay-1" aria-live="polite">
              <span>
                Last calculated:{" "}
                <time dateTime={scores.calculated_at}>
                  {scores.calculated_at_local || scores.calculated_at}
                </time>
              </span>
              <span>
                Next run:{" "}
                <time dateTime={scores.next_run_at || ""}>
                  {scores.next_run_at_local || scores.next_run_at || "After 12:00 AM"}
                </time>
              </span>
              <span>Engine v{scores.engine_version} · Corpus v{scores.corpus_version}</span>
            </div>

            <div className="qs-subhead">
              <h3>Deterministic Pipeline Benchmark (12 Engines)</h3>
              <span className="card-brand-chip mono">
                {scores.total_samples} labeled cases · LLM excluded
              </span>
            </div>

            <div className="qs-grid qs-grid-4 reveal reveal-delay-2">
              {categories.map((cat) => (
                <article key={cat.category} className="qs-card">
                  <div className="qs-card-head">
                    <h3>{cat.label}</h3>
                    <span className="status-badge status-active mono">Live</span>
                  </div>

                  {Array.isArray(cat.engines) && cat.engines.length > 0 ? (
                    <div className="qs-engines-row" aria-label={`Engines measured for ${cat.label}`}>
                      {cat.engines.map((eng) => (
                        <span key={eng} className="qs-engine-chip mono">
                          {eng}
                        </span>
                      ))}
                    </div>
                  ) : null}

                  <div className="qs-metrics-pair">
                    <div className="qs-metric">
                      <span className="qs-metric-label mono">F1 Score</span>
                      <strong className="qs-metric-value">{fmtPct(cat.f1_pct)}</strong>
                      <progress
                        className="qs-bar"
                        max={100}
                        value={typeof cat.f1_pct === "number" ? cat.f1_pct : 0}
                        aria-label={`${cat.label} benchmark F1 score`}
                      />
                    </div>
                    <div className="qs-metric">
                      <span className="qs-metric-label mono">Recall</span>
                      <strong className="qs-metric-value">{fmtPct(cat.recall_pct)}</strong>
                      <progress
                        className="qs-bar qs-bar-recall"
                        max={100}
                        value={typeof cat.recall_pct === "number" ? cat.recall_pct : 0}
                        aria-label={`${cat.label} benchmark Recall score`}
                      />
                    </div>
                  </div>

                  <div className="qs-counts mono">
                    <span>Precision {fmtPct(cat.precision_pct)}</span>
                    <span>
                      TP {cat.tp} · FP {cat.fp} · FN {cat.fn} · {cat.samples_evaluated} cases
                    </span>
                  </div>
                </article>
              ))}
            </div>

            <p className="fine-print left qs-footnote">
              Source: <code>{scores.data_source}</code> · Evaluated in {scores.duration_ms} ms ·{" "}
              {scores.schedule}. {scores.methodology}{" "}
              {scores.pipeline_coverage?.note || ""}
            </p>

            {realWorld ? (
              <div className="qs-rw-block reveal reveal-delay-2">
                <div className="qs-subhead">
                  <div>
                    <h3>Full Software — Real-World Customer PR Outcomes</h3>
                    <p className="muted">
                      Measures the complete CodeClap reviewer (Tier-1 scanners + LLM + cross-model
                      inversion) from human-labeled outcomes: accepted = TP, dismissed = FP, missed
                      = FN.
                    </p>
                  </div>
                  <div className="qs-rw-controls">
                    <div className="seg-tabs qs-seg" role="tablist" aria-label="PR outcome window">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={rwWindow === "all"}
                        className={`seg-tab${rwWindow === "all" ? " is-active" : ""}`}
                        onClick={() => setRwWindow("all")}
                      >
                        All-Time
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={rwWindow === "30d"}
                        className={`seg-tab${rwWindow === "30d" ? " is-active" : ""}`}
                        onClick={() => setRwWindow("30d")}
                      >
                        Last 30 Days
                      </button>
                    </div>
                    <span className="card-brand-chip mono">{rwTotal} labeled</span>
                  </div>
                </div>

                <div className="qs-grid">
                  {rwCats.map((cat) => {
                    const badge = realWorldBadge(cat.status, rwMin);
                    return (
                      <article key={`rw-${cat.category}`} className="qs-card">
                        <div className="qs-card-head">
                          <h3>{cat.label}</h3>
                          <span className={`status-badge mono ${badge.cls}`}>{badge.label}</span>
                        </div>
                        <div className="qs-metrics-pair">
                          <div className="qs-metric">
                            <span className="qs-metric-label mono">F1 Score</span>
                            <strong className="qs-metric-value">{fmtPct(cat.f1_pct)}</strong>
                            <progress
                              className="qs-bar"
                              max={100}
                              value={typeof cat.f1_pct === "number" ? cat.f1_pct : 0}
                              aria-label={`${cat.label} real-world F1 score`}
                            />
                          </div>
                          <div className="qs-metric">
                            <span className="qs-metric-label mono">Recall</span>
                            <strong className="qs-metric-value">{fmtPct(cat.recall_pct)}</strong>
                            <progress
                              className="qs-bar qs-bar-recall"
                              max={100}
                              value={typeof cat.recall_pct === "number" ? cat.recall_pct : 0}
                              aria-label={`${cat.label} real-world Recall score`}
                            />
                          </div>
                        </div>
                        <div className="qs-counts mono">
                          <span>Precision {fmtPct(cat.precision_pct)}</span>
                          <span>
                            Accepted {cat.tp} · Dismissed {cat.fp} · Missed {cat.fn}
                          </span>
                        </div>
                      </article>
                    );
                  })}
                </div>
                <p className="fine-print left qs-footnote">
                  Source: <code>{realWorld.data_source}</code> · {realWorld.methodology}
                </p>
              </div>
            ) : null}

            {history.length > 0 ? (
              <div className="qs-history-wrap reveal reveal-delay-2">
                <div className="qs-subhead">
                  <h3>Nightly Evaluation History</h3>
                  <span className="card-brand-chip mono">Last {history.length} day(s)</span>
                </div>
                <div className="compare-scroll">
                  <table className="compare-table qs-history-table">
                    <thead>
                      <tr>
                        <th scope="col">Date</th>
                        <th scope="col">Security PR (F1 / Rec)</th>
                        <th scope="col">Logging PR (F1 / Rec)</th>
                        <th scope="col">Testing PR (F1 / Rec)</th>
                        <th scope="col">PR Labels</th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.map((row) => {
                        const rw = row.real_world || {};
                        return (
                          <tr key={row.date}>
                            <td className="mono">{row.date}</td>
                            <td className="mono">
                              {fmtPct(rw.security?.f1_pct)} / {fmtPct(rw.security?.recall_pct)}
                            </td>
                            <td className="mono">
                              {fmtPct(rw.logging?.f1_pct)} / {fmtPct(rw.logging?.recall_pct)}
                            </td>
                            <td className="mono">
                              {fmtPct(rw.testing?.f1_pct)} / {fmtPct(rw.testing?.recall_pct)}
                            </td>
                            <td className="mono">{row.real_world_total_labeled ?? 0}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}
          </>
        ) : (
          <div className="inline-alert inline-warn reveal reveal-delay-1" role="status">
            {error ||
              scores?.message ||
              "Live nightly F1 and Recall scores are not available yet. Scores appear automatically after the nightly evaluation completes."}
          </div>
        )}
      </div>
    </section>
  );
}
