import { useState } from "react";

function fmtPct(val) {
  if (typeof val !== "number" || !Number.isFinite(val)) return "—";
  return `${val.toFixed(1)}%`;
}

function statusBadge(status, minSamples) {
  if (status === "measured") return { label: "Live PR Data", cls: "status-active" };
  if (status === "low_confidence") {
    return { label: `Low Sample (<${minSamples})`, cls: "status-trialing" };
  }
  return { label: "Collecting Data", cls: "status-pending" };
}

export default function QualityScoresSection({ scores, error }) {
  const [windowMode, setWindowMode] = useState("all");
  const categories =
    windowMode === "30d" && Array.isArray(scores?.rolling_30d)
      ? scores.rolling_30d
      : Array.isArray(scores?.categories)
        ? scores.categories
        : [];
  const totalLabeled =
    windowMode === "30d"
      ? Number(scores?.total_labeled_30d || 0)
      : Number(scores?.total_labeled || 0);
  const minSamples = Number(scores?.min_sample_threshold || 20);
  const hasTimestamp = Boolean(scores?.calculated_at);
  const allTimeLabeled = Number(scores?.total_labeled || 0);
  const hasRealScores = Boolean(
    scores?.available &&
      allTimeLabeled > 0 &&
      Array.isArray(scores?.categories) &&
      scores.categories.length > 0
  );
  const history = Array.isArray(scores?.history)
    ? scores.history.filter((row) => Number(row?.total_labeled || 0) > 0).slice(-14).reverse()
    : [];

  return (
    <section id="quality-scores" className="section section-subtle">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Live Nightly Evaluation</span>
          <h2>Real-world F1 &amp; Recall — Security, Logging &amp; Testing.</h2>
          <p>
            Calculated every night after 12:00 AM exclusively from real human-labeled customer PR
            finding outcomes (accepted = TP, dismissed = FP, missed = FN). Zero hardcoded, mock, or
            synthetic scores are ever calculated or shown.
          </p>
        </div>

        {hasTimestamp ? (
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
            <span>{scores.schedule}</span>
          </div>
        ) : null}

        {error ? (
          <div className="inline-alert inline-warn reveal reveal-delay-1" role="status">
            {error}
          </div>
        ) : hasRealScores ? (
          <>
            <div className="qs-subhead">
              <h3>Customer PR Outcomes</h3>
              <div className="qs-rw-controls">
                <div className="seg-tabs qs-seg" role="tablist" aria-label="PR outcome window">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={windowMode === "all"}
                    className={`seg-tab${windowMode === "all" ? " is-active" : ""}`}
                    onClick={() => setWindowMode("all")}
                  >
                    All-Time
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={windowMode === "30d"}
                    className={`seg-tab${windowMode === "30d" ? " is-active" : ""}`}
                    onClick={() => setWindowMode("30d")}
                  >
                    Last 30 Days
                  </button>
                </div>
                <span className="card-brand-chip mono">{totalLabeled} labeled outcomes</span>
              </div>
            </div>

            <div className="qs-grid reveal reveal-delay-2">
              {categories.map((cat) => {
                const badge = statusBadge(cat.status, minSamples);
                return (
                  <article key={cat.category} className="qs-card">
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
                          aria-label={`${cat.label} F1 score`}
                        />
                      </div>
                      <div className="qs-metric">
                        <span className="qs-metric-label mono">Recall</span>
                        <strong className="qs-metric-value">{fmtPct(cat.recall_pct)}</strong>
                        <progress
                          className="qs-bar qs-bar-recall"
                          max={100}
                          value={typeof cat.recall_pct === "number" ? cat.recall_pct : 0}
                          aria-label={`${cat.label} Recall score`}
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
              Source: <code>{scores.data_source}</code> · {scores.methodology}
            </p>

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
                        <th scope="col">Security (F1 / Rec)</th>
                        <th scope="col">Logging (F1 / Rec)</th>
                        <th scope="col">Testing (F1 / Rec)</th>
                        <th scope="col">Labels</th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.map((row) => {
                        const s = row.scores || {};
                        return (
                          <tr key={row.date}>
                            <td className="mono">{row.date}</td>
                            <td className="mono">
                              {fmtPct(s.security?.f1_pct)} / {fmtPct(s.security?.recall_pct)}
                            </td>
                            <td className="mono">
                              {fmtPct(s.logging?.f1_pct)} / {fmtPct(s.logging?.recall_pct)}
                            </td>
                            <td className="mono">
                              {fmtPct(s.testing?.f1_pct)} / {fmtPct(s.testing?.recall_pct)}
                            </td>
                            <td className="mono">{row.total_labeled ?? 0}</td>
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
            No live customer PR finding outcomes have been recorded yet. Real F1 and Recall scores
            for Security, Logging, and Testing will appear here automatically after the next nightly
            run once reviewers label PR findings as accepted, dismissed, or missed. No hardcoded or
            mock data is displayed.
          </div>
        )}
      </div>
    </section>
  );
}
