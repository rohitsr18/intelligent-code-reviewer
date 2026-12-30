import { useState } from "react";
import { getBridge, isValidServerUrl, normalizeServerUrl } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

export default function SettingsView({
  serverUrl,
  onServerUrlChange,
  engineReady,
  onStartEngine,
  onStopEngine,
  workspace,
  entitlement,
  user,
  theme,
  onToggleTheme,
  onSignOut,
}) {
  const [urlDraft, setUrlDraft] = useState(serverUrl);
  const [hookStatus, setHookStatus] = useState("");
  const [error, setError] = useState("");
  const bridge = getBridge();

  function saveUrl(e) {
    e.preventDefault();
    setError("");
    const safe = normalizeServerUrl(urlDraft);
    if (!isValidServerUrl(safe)) {
      setError("Remote server URL must use https:// (plain http:// allowed on localhost only).");
      return;
    }
    onServerUrlChange(safe);
    setHookStatus(`Connected endpoint updated to ${safe}.`);
  }

  async function installHook() {
    setError("");
    setHookStatus("");
    if (!bridge || !workspace?.path) {
      setError("Open a local repository workspace in the Desktop App first.");
      return;
    }
    try {
      const res = await bridge.installPrePushHook(workspace.path);
      setHookStatus(res.output || "Installed CodeClap pre-push hook.");
    } catch (err) {
      setError(err?.message || "Failed to install git pre-push hook.");
    }
  }

  return (
    <>
      <div className="view-header">
        <div>
          <h1>Settings &amp; Engine</h1>
          <p>Manage local engine runtime, remote VPC endpoint, git hooks, and account access.</p>
        </div>
      </div>

      {hookStatus ? <div className="alert alert-ok">{hookStatus}</div> : null}
      {error ? <div className="alert alert-danger">{error}</div> : null}

      <div className="grid-2">
        <div className="card">
          <h2 className="card-title">CodeClap Engine</h2>
          <div className="inspector-kv">
            <span>Status</span>
            <strong className="status-item">
              <span className={`dot ${engineReady ? "dot-ok" : "dot-warn"}`} />
              {engineReady ? "Connected" : "Offline"}
            </strong>
          </div>
          <div className="inspector-kv">
            <span>Runtime</span>
            <strong className="mono">{bridge ? "Electron Desktop" : "Web Studio Preview"}</strong>
          </div>
          <form className="auth-form" onSubmit={saveUrl}>
            <label className="field">
              <span className="field-label">Server URL</span>
              <input className="input mono" value={urlDraft} onChange={(e) => setUrlDraft(e.target.value)} />
            </label>
            <div className="toolbar">
              <button type="submit" className="btn btn-primary btn-sm">Save Endpoint</button>
              {bridge ? (
                engineReady ? (
                  <button type="button" className="btn btn-sm" onClick={onStopEngine}>Stop Local Engine</button>
                ) : (
                  <button type="button" className="btn btn-sm" onClick={onStartEngine}>Start Local Engine</button>
                )
              ) : null}
            </div>
          </form>
        </div>

        <div className="card">
          <h2 className="card-title">Account &amp; Subscription</h2>
          <div className="inspector-kv">
            <span>Signed in as</span>
            <strong>{user?.email || user?.display_name || "Active subscriber"}</strong>
          </div>
          <div className="inspector-kv">
            <span>Subscription</span>
            <span className={`pill mono ${entitlement?.has_active_subscription ? "pill-ok" : "pill-warn"}`}>
              {entitlement?.status || "unknown"}
            </span>
          </div>
          <div className="inspector-kv">
            <span>Theme</span>
            <button type="button" className="btn btn-sm" onClick={onToggleTheme}>
              <Icon name={theme === "dark" ? "sun" : "moon"} className="icon-svg icon-sm" />
              {theme === "dark" ? "Switch to Light" : "Switch to Dark"}
            </button>
          </div>
          <div className="toolbar">
            <button type="button" className="btn btn-danger btn-sm" onClick={onSignOut}>
              <Icon name="logout" className="icon-svg icon-sm" />
              Sign Out
            </button>
          </div>
        </div>
      </div>

      <div className="card">
        <h2 className="card-title">Local Pre-Push Gatekeeper Hook</h2>
        <p className="finding-desc">
          Install the CodeClap pre-push Git hook in your active repository so every outgoing commit
          is scanned locally for secrets and critical defects before leaving your machine.
        </p>
        <div className="toolbar">
          <button type="button" className="btn btn-primary btn-sm" onClick={installHook}>
            Install Pre-Push Hook
          </button>
          <span className="mono finding-meta">
            Workspace: {workspace?.path || "None selected"}
          </span>
        </div>
      </div>
    </>
  );
}
