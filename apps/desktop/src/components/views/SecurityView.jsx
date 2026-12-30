import { useState } from "react";
import { apiRequest, triggerBlobDownload } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

const SEC_TABS = [
  { id: "sast", label: "SAST" },
  { id: "mcp", label: "MCP & Agentic" },
  { id: "iac", label: "IaC & Cloud" },
  { id: "sca", label: "Dependencies (SCA)" },
  { id: "sbom", label: "SBOM Export" },
];

export default function SecurityView({ serverUrl, token, code, filename }) {
  const [tab, setTab] = useState("sast");
  const [sbomFormat, setSbomFormat] = useState("cyclonedx");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  async function runScan() {
    setError("");
    setResult(null);
    if (!code.trim()) {
      setError("Open a file or paste code/manifest content first.");
      return;
    }
    setBusy(true);
    try {
      let res;
      if (tab === "sast") {
        res = await apiRequest(serverUrl, "/api/v1/review/scan-sast", {
          method: "POST",
          body: { code, filename: filename || "module.py", language: "auto" },
          token,
        });
      } else if (tab === "mcp") {
        res = await apiRequest(serverUrl, "/api/v1/review/scan-mcp", {
          method: "POST",
          body: { code, filename: filename || "agent.py" },
          token,
        });
      } else if (tab === "iac") {
        res = await apiRequest(serverUrl, "/api/v1/review/scan-iac", {
          method: "POST",
          body: { files: [{ path: filename || "main.tf", content: code }] },
          token,
        });
      } else if (tab === "sca") {
        res = await apiRequest(serverUrl, "/api/v1/review/audit-dependencies", {
          method: "POST",
          body: { manifest_content: code, filename: filename || "requirements.txt" },
          token,
        });
      } else {
        res = await apiRequest(serverUrl, "/api/v1/review/sbom", {
          method: "POST",
          body: {
            manifest_content: code,
            manifest_filename: filename || "requirements.txt",
            sbom_format: sbomFormat,
          },
          token,
        });
      }
      setResult(res);
    } catch (err) {
      setError(err?.message || "Security scan failed.");
    } finally {
      setBusy(false);
    }
  }

  function downloadSbom() {
    if (!result?.sbom) return;
    const blob = new Blob([JSON.stringify(result.sbom, null, 2)], { type: "application/json" });
    triggerBlobDownload(blob, `codeclap-sbom-${sbomFormat}.json`);
  }

  const findings = Array.isArray(result?.findings) ? result.findings : [];

  return (
    <>
      <div className="view-header">
        <div>
          <h1>Security Suite</h1>
          <p>SAST, MCP/agentic scope guard, IaC &amp; cloud misconfigs, SCA, and SBOM exports.</p>
        </div>
        <div className="toolbar">
          {tab === "sbom" ? (
            <select
              className="select"
              value={sbomFormat}
              onChange={(e) => setSbomFormat(e.target.value)}
            >
              <option value="cyclonedx">CycloneDX 1.5</option>
              <option value="spdx">SPDX 2.3</option>
            </select>
          ) : null}
          <button type="button" className="btn btn-primary" onClick={runScan} disabled={busy}>
            <Icon name="shield" className="icon-svg icon-sm" />
            {busy ? "Scanning…" : `Run ${SEC_TABS.find((t) => t.id === tab)?.label}`}
          </button>
          {tab === "sbom" && result?.sbom ? (
            <button type="button" className="btn" onClick={downloadSbom}>
              <Icon name="download" className="icon-svg icon-sm" />
              Download JSON
            </button>
          ) : null}
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="Security scanners">
        {SEC_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            className={`tab${tab === t.id ? " is-active" : ""}`}
            onClick={() => {
              setTab(t.id);
              setResult(null);
              setError("");
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="card">
        <div className="card-head">
          <strong className="card-title">Active Target: {filename || "snippet"}</strong>
          <span className="pill mono">{code.split("\n").length} lines</span>
        </div>
        {error ? (
          <div className="alert alert-danger" role="alert">
            {error}
          </div>
        ) : null}

        {!result ? (
          <div className="empty-state">
            <Icon name="shield" className="icon-svg icon-lg" />
            <strong>Ready to scan</strong>
            <p>
              Select a scanner tab above and click Run to inspect the active file in your
              workspace.
            </p>
          </div>
        ) : tab === "sbom" ? (
          <>
            <div className="grid-3">
              <div className="kpi">
                <span className="kpi-label">Format</span>
                <strong className="kpi-val">{String(result.format || sbomFormat).toUpperCase()}</strong>
              </div>
              <div className="kpi">
                <span className="kpi-label">Components</span>
                <strong className="kpi-val">{result.components_count ?? 0}</strong>
              </div>
              <div className="kpi">
                <span className="kpi-label">SHA-256</span>
                <strong className="mono kpi-sub">{String(result.sha256 || "").slice(0, 18)}…</strong>
              </div>
            </div>
            <pre className="code-pre">{JSON.stringify(result.sbom, null, 2)}</pre>
          </>
        ) : (
          <>
            <div className="grid-3">
              <div className="kpi">
                <span className="kpi-label">Findings</span>
                <strong className="kpi-val">{result.total_findings ?? findings.length}</strong>
              </div>
              <div className="kpi">
                <span className="kpi-label">Status</span>
                <strong className="kpi-val">
                  {result.blocking || (result.vulnerable_packages_count || 0) > 0
                    ? "Action Required"
                    : "Clean"}
                </strong>
              </div>
              <div className="kpi">
                <span className="kpi-label">Target</span>
                <strong className="kpi-sub mono">{filename || "inline"}</strong>
              </div>
            </div>
            {findings.length === 0 ? (
              <div className="alert alert-ok">No security issues detected.</div>
            ) : (
              findings.map((f, idx) => (
                <article
                  key={`${f.rule_id || "sec"}-${idx}`}
                  className={`finding-card sev-${String(f.severity || "low").toLowerCase()}`}
                >
                  <div className="finding-head">
                    <span className="finding-title">{f.title || f.rule_id}</span>
                    <span className="pill mono">{f.severity}</span>
                  </div>
                  <p className="finding-desc">{f.description || f.message}</p>
                  {f.remediation ? <pre className="code-pre">{f.remediation}</pre> : null}
                </article>
              ))
            )}
          </>
        )}
      </div>
    </>
  );
}
