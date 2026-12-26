function fmtPct(val) {
  if (typeof val !== "number" || !Number.isFinite(val)) return "—";
  return `${val.toFixed(1)}%`;
}

export default function QualityScoresSection({ scores, error }) {
  const categories = Array.isArray(scores?.categories) ? scores.categories : [];
  const hasLiveData = Boolean(scores?.available && categories.length > 0 && scores?.calculated_at);

  return (
    <section id="quality-scores" className="section section-subtle">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Live Nightly Evaluation</span>
          <h2>F1 &amp; Recall across Security, Logging &amp; Testing.</h2>
          <p>
            Calculated live every night after 12:00 AM by executing CodeClap&apos;s production
            analyzers against a versioned labeled corpus. Zero static or placeholder scores.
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

            <div className="qs-grid reveal reveal-delay-2">
              {categories.map((cat) => (
                <article key={cat.category} className="qs-card">
                  <div className="qs-card-head">
                    <h3>{cat.label}</h3>
                    <span className="status-badge status-active mono">Live</span>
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
                      TP {cat.tp} · FP {cat.fp} · FN {cat.fn} · {cat.samples_evaluated} cases
                    </span>
                  </div>
                </article>
              ))}
            </div>

            <p className="fine-print left qs-footnote">
              Source: <code>{scores.data_source}</code> · Evaluated in {scores.duration_ms} ms ·{" "}
              {scores.schedule}. {scores.methodology} Reflects deterministic checks on the{" "}
              {scores.total_samples}-case labeled corpus, not all real-world pull requests.
            </p>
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
