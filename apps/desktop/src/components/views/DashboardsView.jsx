import { useCallback, useEffect, useState } from "react";
import { apiDownloadBlob, apiRequest, triggerBlobDownload } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

function fmtPct(v) {
  return typeof v === "number" && Number.isFinite(v) ? `${v.toFixed(1)}%` : "—";
}

export default function DashboardsView({ serverUrl, token }) {
  const [quality, setQuality] = useState(null);
  const [security, setSecurity] = useState(null);
  const [productivity, setProductivity] = useState(null);
  const [scores, setScores] = useState(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      const [q, s, p, qs] = await Promise.all([
        apiRequest(serverUrl, "/api/v1/dashboards/quality", { token }),
        apiRequest(serverUrl, "/api/v1/dashboards/security", { token }),
        apiRequest(serverUrl, "/api/v1/dashboards/productivity", { token }),
        apiRequest(serverUrl, "/api/v1/public/quality-scores"),
      ]);
      setQuality(q);
      setSecurity(s);
      setProductivity(p);
      setScores(qs);
    } catch (err) {
      setError(err?.message || "Failed to fetch live dashboard metrics.");
    }
  }, [serverUrl, token]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleExport(format) {
    setNotice("");
    setError("");
    try {
      const { blob, sha256 } = await apiDownloadBlob(
        serverUrl,
        `/api/v1/reports/audit/export?format=${format}&scope=compliance`,
        token
      );
      triggerBlobDownload(blob, `codeclap-compliance-audit.${format}`);
      setNotice(`Exported ${format.toUpperCase()} report (SHA-256: ${sha256.slice(0, 16)}…).`);
    } catch (err) {
      setError(err?.message || "Export failed.");
    }
  }

  const liveCats = Array.isArray(scores?.categories) ? scores.categories : [];

  return (
    <>
      <div className="view-header">
        <div>
          <h1>Dashboards &amp; Live Scores</h1>
          <p>Real-time quality, security, productivity telemetry, and compliance exports.</p>
        </div>
        <div className="toolbar">
          <button type="button" className="btn btn-sm" onClick={() => handleExport("csv")}>
            <Icon name="download" className="icon-svg icon-sm" />
            Export CSV
          </button>
          <button type="button" className="btn btn-sm" onClick={() => handleExport("pdf")}>
            <Icon name="download" className="icon-svg icon-sm" />
            Export PDF
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      {notice ? <div className="alert alert-ok">{notice}</div> : null}
      {error ? <div className="alert alert-danger">{error}</div> : null}

      <div className="grid-4">
        <div className="kpi">
          <span className="kpi-label">Reviews Analyzed</span>
          <strong className="kpi-val">{quality?.reviews_analyzed ?? 0}</strong>
          <span className="kpi-sub">Avg score: {quality?.avg_score ?? 0}</span>
        </div>
        <div className="kpi">
          <span className="kpi-label">Security Findings</span>
          <strong className="kpi-val">{security?.total_findings ?? 0}</strong>
          <span className="kpi-sub">Open: {security?.open_findings ?? 0}</span>
        </div>
        <div className="kpi">
          <span className="kpi-label">PR Cycle Time</span>
          <strong className="kpi-val">
            {productivity?.pr_cycle_time_avg_hours != null
              ? `${productivity.pr_cycle_time_avg_hours}h`
              : "—"}
          </strong>
          <span className="kpi-sub">PRs: {productivity?.total_prs_reviewed ?? 0}</span>
        </div>
        <div className="kpi">
          <span className="kpi-label">Labeled Outcomes</span>
          <strong className="kpi-val">{scores?.total_labeled ?? 0}</strong>
          <span className="kpi-sub">
            {scores?.available ? "Live PR data active" : "Collecting real data"}
          </span>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <h2 className="card-title">Live Nightly F1 &amp; Recall</h2>
          {scores?.calculated_at_local ? (
            <span className="pill mono">Calculated: {scores.calculated_at_local}</span>
          ) : null}
        </div>
        {!scores?.available ? (
          <div className="alert alert-warn">
            No live customer PR finding outcomes have been recorded yet. Zero fake or mock numbers
            are ever shown. Label findings in Studio Review (Accept / Dismiss / Missed) to populate
            live scores.
          </div>
        ) : null}
        <div className="grid-3">
          {liveCats.map((c) => (
            <div key={c.category} className="kpi">
              <span className="kpi-label">{c.label}</span>
              <strong className="kpi-val">F1 {fmtPct(c.f1_pct)}</strong>
              <span className="kpi-sub mono">
                Recall {fmtPct(c.recall_pct)} · TP {c.tp} · FP {c.fp} · FN {c.fn}
              </span>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}
