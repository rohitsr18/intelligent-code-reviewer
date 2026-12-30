import { useState } from "react";
import { apiRequest } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

function sevClass(sev) {
  const s = String(sev || "info").toLowerCase();
  if (s === "critical") return "sev-critical";
  if (s === "high") return "sev-high";
  if (s === "medium") return "sev-medium";
  return "sev-low";
}

function sevPill(sev) {
  const s = String(sev || "info").toLowerCase();
  if (s === "critical" || s === "high") return "pill-danger";
  if (s === "medium") return "pill-warn";
  return "pill-info";
}

export default function ReviewView({
  serverUrl,
  token,
  code,
  filename,
  onCodeChange,
  onFilenameChange,
  models,
  activeReview,
  onReviewComplete,
  onLoadGitDiff,
  hasDesktopBridge,
  options,
  onOptionsChange,
}) {
  const [busy, setBusy] = useState(false);
  const [compressResult, setCompressResult] = useState(null);
  const [error, setError] = useState("");
  const [labelNotice, setLabelNotice] = useState("");

  async function runReview() {
    setError("");
    setLabelNotice("");
    if (!code.trim()) {
      setError("Paste code or open a workspace file first.");
      return;
    }
    setBusy(true);
    try {
      const payload = {
        code,
        filename: filename || "snippet.py",
        language: "auto",
        tier1_only: options.tier1Only,
        model_inversion: options.modelInversion,
        author_model: options.authorModel,
        compress_context: options.compressContext,
        quiet_mode: options.quietMode,
        evidence_gate: options.evidenceGate,
        model: options.model || null,
      };
      const res = await apiRequest(serverUrl, "/api/v1/review/submit", {
        method: "POST",
        body: payload,
        token,
      });
      onReviewComplete(res);
    } catch (err) {
      setError(err?.message || "Review failed.");
    } finally {
      setBusy(false);
    }
  }

  async function previewPacket() {
    setError("");
    if (!code.trim()) return;
    try {
      const res = await apiRequest(serverUrl, "/api/v1/review/compress-packet", {
        method: "POST",
        body: { code, filename: filename || "snippet.py", tier1_only: true },
        token,
      });
      setCompressResult(res);
    } catch (err) {
      setError(err?.message || "Packet compression failed.");
    }
  }

  async function labelFinding(finding, idx, outcome) {
    if (!activeReview?.review_id) return;
    const catRaw = String(finding.category || "").toLowerCase();
    const category = catRaw.includes("sec")
      ? "security"
      : catRaw.includes("log")
        ? "logging"
        : catRaw.includes("test")
          ? "testing"
          : "security";
    try {
      await apiRequest(serverUrl, `/api/v1/reviews/${activeReview.review_id}/finding-outcomes`, {
        method: "POST",
        body: {
          category,
          outcome,
          finding_id: `${finding.rule_id || "finding"}-${idx + 1}`,
          note: `Desktop Studio label: ${outcome}`,
        },
        token,
      });
      setLabelNotice(`Recorded "${outcome}" (${category}) for nightly live F1 & Recall.`);
    } catch (err) {
      setLabelNotice(err?.message || "Could not record finding outcome.");
    }
  }

  const analysis = activeReview?.analysis;
  const findings = Array.isArray(analysis?.findings) ? analysis.findings : [];

  return (
    <>
      <div className="view-header">
        <div>
          <h1>Studio Review</h1>
          <p>Cross-model, DLP-redacted, evidence-gated pull request and file review.</p>
        </div>
        <div className="toolbar">
          {hasDesktopBridge ? (
            <button type="button" className="btn btn-sm" onClick={onLoadGitDiff}>
              <Icon name="git" className="icon-svg icon-sm" />
              Load Git Diff
            </button>
          ) : null}
          <button type="button" className="btn btn-sm" onClick={previewPacket} disabled={!code.trim()}>
            Compress Packet
          </button>
          <button type="button" className="btn btn-primary" onClick={runReview} disabled={busy}>
            <Icon name="play" className="icon-svg icon-sm" />
            {busy ? "Analyzing…" : "Run Review"}
          </button>
        </div>
      </div>

      <div className="toolbar">
        <button
          type="button"
          className={`chip-toggle${options.modelInversion ? " is-on" : ""}`}
          onClick={() => onOptionsChange({ ...options, modelInversion: !options.modelInversion })}
        >
          <Icon name="swap" className="icon-svg icon-sm" />
          Model Inversion
        </button>
        <button
          type="button"
          className={`chip-toggle${options.tier1Only ? " is-on" : ""}`}
          onClick={() => onOptionsChange({ ...options, tier1Only: !options.tier1Only })}
        >
          Tier-1 Zero-Cost
        </button>
        <button
          type="button"
          className={`chip-toggle${options.compressContext ? " is-on" : ""}`}
          onClick={() => onOptionsChange({ ...options, compressContext: !options.compressContext })}
        >
          AST Compression
        </button>
        <button
          type="button"
          className={`chip-toggle${options.quietMode ? " is-on" : ""}`}
          onClick={() => onOptionsChange({ ...options, quietMode: !options.quietMode })}
        >
          Quiet Mode
        </button>
        <button
          type="button"
          className={`chip-toggle${options.evidenceGate ? " is-on" : ""}`}
          onClick={() => onOptionsChange({ ...options, evidenceGate: !options.evidenceGate })}
        >
          Evidence Gate
        </button>
        <select
          className="select"
          aria-label="Author model family"
          value={options.authorModel}
          onChange={(e) => onOptionsChange({ ...options, authorModel: e.target.value })}
        >
          <option value="auto">Author: Auto-detect</option>
          <option value="claude">Author: Claude</option>
          <option value="gpt">Author: GPT</option>
          <option value="gemini">Author: Gemini</option>
        </select>
        {!options.modelInversion && models.length > 0 ? (
          <select
            className="select"
            aria-label="Review model"
            value={options.model}
            onChange={(e) => onOptionsChange({ ...options, model: e.target.value })}
          >
            <option value="">Reviewer: Default</option>
            {models.map((m) => (
              <option key={m.id} value={m.id}>
                {m.display_name || m.id}
              </option>
            ))}
          </select>
        ) : null}
      </div>

      {error ? (
        <div className="alert alert-danger" role="alert">
          {error}
        </div>
      ) : null}
      {labelNotice ? (
        <div className="alert alert-ok" role="status">
          {labelNotice}
        </div>
      ) : null}

      <div className="split-review">
        <div className="pane">
          <div className="card-head">
            <input
              className="input mono"
              aria-label="Active filename"
              value={filename}
              onChange={(e) => onFilenameChange(e.target.value)}
              placeholder="path/to/file.py"
            />
          </div>
          <textarea
            className="code-editor"
            aria-label="Code or unified diff input"
            value={code}
            onChange={(e) => onCodeChange(e.target.value)}
            placeholder="Paste source code or a unified git diff, or pick a file from the workspace explorer…"
            spellCheck={false}
          />
          {compressResult ? (
            <div className="alert alert-ok mono">
              Compressed Packet: saved ~{compressResult.estimated_tokens_saved ?? 0} tokens
              {compressResult.compression_ratio != null
                ? ` (${Math.round((1 - compressResult.compression_ratio) * 100)}% reduction)`
                : ""}
            </div>
          ) : null}
        </div>

        <div className="pane">
          <div className="card-head">
            <h2 className="card-title">Review Thread</h2>
            {analysis ? (
              <span className="pill pill-brand mono">
                Score {analysis.overall_score ?? "—"}/100 · {findings.length} finding(s)
              </span>
            ) : null}
          </div>

          <div className="pane-scroll">
            {!activeReview ? (
              <div className="empty-state">
                <Icon name="review" className="icon-svg icon-lg" />
                <strong>Ready to review</strong>
                <p>
                  Click <strong>Run Review</strong> (or press <code>⌘↵</code> / <code>Ctrl+↵</code>)
                  to run local DLP redaction, deterministic Tier-1 checks, and optional cross-model
                  analysis.
                </p>
              </div>
            ) : (
              <>
                <div className="card">
                  <div className="card-head">
                    <span className="pill pill-ok mono">{activeReview.status || "reviewed"}</span>
                    <span className="mono finding-meta">
                      {activeReview.language} · {activeReview.redactions_count || 0} redacted ·{" "}
                      {analysis?.model_used || "tier1"}
                    </span>
                  </div>
                  <p className="finding-desc">{analysis?.summary || "Analysis completed."}</p>
                  <progress className="progress" max={100} value={analysis?.overall_score || 0} />
                </div>

                {findings.length === 0 ? (
                  <div className="alert alert-ok">
                    No issues found in this payload. Clean pass!
                  </div>
                ) : (
                  findings.map((f, idx) => (
                    <article key={`${f.rule_id || "f"}-${idx}`} className={`finding-card ${sevClass(f.severity)}`}>
                      <div className="finding-head">
                        <span className="finding-title">{f.title || f.rule_id || "Finding"}</span>
                        <span className={`pill mono ${sevPill(f.severity)}`}>{f.severity}</span>
                      </div>
                      <p className="finding-desc">{f.description}</p>
                      <div className="finding-meta mono">
                        {f.rule_id ? <span>{f.rule_id}</span> : null}
                        {f.line_number ? <span>L{f.line_number}</span> : null}
                        {f.category ? <span>{f.category}</span> : null}
                      </div>
                      {f.suggested_fix ? <pre className="code-pre">{f.suggested_fix}</pre> : null}
                      <div className="toolbar">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => labelFinding(f, idx, "accepted")}
                        >
                          Accept (TP)
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => labelFinding(f, idx, "dismissed")}
                        >
                          Dismiss (FP)
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => labelFinding(f, idx, "missed")}
                        >
                          Mark Missed (FN)
                        </button>
                      </div>
                    </article>
                  ))
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
