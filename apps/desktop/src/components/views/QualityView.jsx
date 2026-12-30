import { useState } from "react";
import { apiRequest } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

const TOOLS = [
  { id: "slop", label: "AI Slop" },
  { id: "complexity", label: "Complexity" },
  { id: "tests", label: "Test Audit" },
  { id: "artifacts", label: "Artifacts" },
  { id: "drift", label: "Contract Drift" },
  { id: "arch", label: "Arch Lint" },
  { id: "blast", label: "Blast Radius" },
  { id: "docstrings", label: "Docstrings" },
  { id: "repo", label: "Repo Scan" },
  { id: "coverage", label: "Coverage" },
  { id: "gate", label: "Quality Gate" },
];

export default function QualityView({ serverUrl, token, code, filename }) {
  const [tool, setTool] = useState("slop");
  const [coverageInput, setCoverageInput] = useState(
    "SF:app/main.py\nDA:1,1\nDA:2,1\nDA:3,1\nDA:4,0\nend_of_record\n"
  );
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  async function runTool() {
    setError("");
    setResult(null);
    setBusy(true);
    try {
      const fn = filename || "module.py";
      let res;
      switch (tool) {
        case "slop":
          res = await apiRequest(serverUrl, "/api/v1/review/detect-slop", {
            method: "POST",
            body: { code, filename: fn },
            token,
          });
          break;
        case "complexity":
          res = await apiRequest(serverUrl, "/api/v1/review/complexity-smells", {
            method: "POST",
            body: { code, language: "python" },
            token,
          });
          break;
        case "tests":
          res = await apiRequest(serverUrl, "/api/v1/review/audit-tests", {
            method: "POST",
            body: { code, filename: fn },
            token,
          });
          break;
        case "artifacts":
          res = await apiRequest(serverUrl, "/api/v1/review/sweep-artifacts", {
            method: "POST",
            body: { code, filename: fn },
            token,
          });
          break;
        case "drift":
          res = await apiRequest(serverUrl, "/api/v1/review/detect-contract-drift", {
            method: "POST",
            body: { code, filename: fn },
            token,
          });
          break;
        case "arch":
          res = await apiRequest(serverUrl, "/api/v1/review/lint-architecture", {
            method: "POST",
            body: { code, filename: fn },
            token,
          });
          break;
        case "blast":
          res = await apiRequest(serverUrl, "/api/v1/review/blast-radius", {
            method: "POST",
            body: { code, filename: fn },
            token,
          });
          break;
        case "docstrings":
          res = await apiRequest(serverUrl, "/api/v1/review/generate-docstrings", {
            method: "POST",
            body: { code, language: "python" },
            token,
          });
          break;
        case "repo":
          res = await apiRequest(serverUrl, "/api/v1/review/scan-repo", {
            method: "POST",
            body: { files: [{ path: fn, content: code }] },
            token,
          });
          break;
        case "coverage":
          res = await apiRequest(serverUrl, "/api/v1/review/coverage-check", {
            method: "POST",
            body: { report_content: coverageInput, report_format: "auto", min_total_pct: 80.0 },
            token,
          });
          break;
        default:
          res = await apiRequest(serverUrl, "/api/v1/review/quality-gate", {
            method: "POST",
            body: { review_score: 88, critical_findings: 0, high_findings: 0, total_coverage_pct: 90.0 },
            token,
          });
      }
      setResult(res);
    } catch (err) {
      setError(err?.message || "Analyzer failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="view-header">
        <div>
          <h1>Quality &amp; Risk</h1>
          <p>Slop detection, complexity, test health, blast radius, coverage, and merge gates.</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={runTool} disabled={busy}>
          <Icon name="gauge" className="icon-svg icon-sm" />
          {busy ? "Running…" : `Run ${TOOLS.find((t) => t.id === tool)?.label}`}
        </button>
      </div>

      <div className="tabs" role="tablist" aria-label="Quality analyzers">
        {TOOLS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tool === t.id}
            className={`tab${tool === t.id ? " is-active" : ""}`}
            onClick={() => {
              setTool(t.id);
              setResult(null);
              setError("");
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tool === "coverage" ? (
        <label className="field">
          <span className="field-label">Cobertura XML / LCOV / pytest JSON report</span>
          <textarea
            className="textarea"
            rows={6}
            value={coverageInput}
            onChange={(e) => setCoverageInput(e.target.value)}
          />
        </label>
      ) : null}

      {error ? (
        <div className="alert alert-danger" role="alert">
          {error}
        </div>
      ) : null}

      <div className="card">
        <div className="card-head">
          <h2 className="card-title">{TOOLS.find((t) => t.id === tool)?.label} Result</h2>
          <span className="pill mono">{filename || "inline"}</span>
        </div>
        {!result ? (
          <div className="empty-state">
            <Icon name="gauge" className="icon-svg icon-lg" />
            <strong>Ready to analyze</strong>
            <p>Click Run to evaluate the active workspace file with CodeClap deterministic checks.</p>
          </div>
        ) : (
          <pre className="code-pre">{JSON.stringify(result, null, 2)}</pre>
        )}
      </div>
    </>
  );
}
