import { useState } from "react";
import { apiRequest, getBridge, isValidServerUrl, normalizeServerUrl } from "../shared/bridge.js";
import { CodeClapMark, CodeClapWordmark } from "./CodeClapLogo.jsx";
import { Icon } from "./Icons.jsx";

export default function AuthGate({
  serverUrl,
  onServerUrlChange,
  engineReady,
  onStartEngine,
  lockedEntitlement,
  onAuthenticated,
  onSignOut,
}) {
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const bridge = getBridge();

  async function handleSignIn(e) {
    e.preventDefault();
    setError("");
    const safeUrl = normalizeServerUrl(serverUrl);
    if (!isValidServerUrl(safeUrl)) {
      setError("Server URL must use https:// outside localhost / 127.0.0.1.");
      return;
    }
    if (!identifier.trim() || !password) {
      setError("Enter your email or phone number and password.");
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest(safeUrl, "/api/v1/public/auth/device-token", {
        method: "POST",
        body: { identifier: identifier.trim(), password },
      });
      const token = String(res?.access_token || "").trim();
      if (!token) throw new Error("Server did not return a valid session token.");
      const ent = await apiRequest(safeUrl, "/api/v1/public/account/entitlement", { token });
      if (bridge) {
        await bridge.storeToken(token);
      }
      onAuthenticated({
        serverUrl: safeUrl,
        token,
        user: res.user || null,
        entitlement: ent,
      });
    } catch (err) {
      setError(err?.message || "Unable to sign in. Verify your server URL and credentials.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-screen">
      <aside className="auth-hero">
        <div className="brand-inline">
          <CodeClapMark className="brand-svg brand-svg-lg" />
          <CodeClapWordmark className="brand-name brand-name-lg" />
          <span className="pill pill-brand mono">Studio</span>
        </div>

        <div className="auth-hero-copy">
          <h1>Autonomous code review, right on your desktop.</h1>
          <p>
            Open any local repository on macOS or Windows. Catch secrets before push, run
            cross-model reviews, scan SAST, MCP, IaC, and dependencies, and ship verified fixes —
            all inside one fast, privacy-first workstation.
          </p>
          <div className="auth-feature-grid">
            <div className="auth-feature-card">
              <strong>Cross-Model Review</strong>
              <span>Route diffs to a second model family to remove blind spots.</span>
            </div>
            <div className="auth-feature-card">
              <strong>Local Secret Redaction</strong>
              <span>21 sensitive token classes masked before anything leaves your Mac or PC.</span>
            </div>
            <div className="auth-feature-card">
              <strong>Security &amp; IaC Gates</strong>
              <span>SAST, MCP tool scopes, Terraform/K8s, SCA, and CycloneDX/SPDX SBOM.</span>
            </div>
            <div className="auth-feature-card">
              <strong>Verified Auto-Fix &amp; Memory</strong>
              <span>Batch patch plans, PR Q&amp;A, postmortem rules, and live F1/Recall tracking.</span>
            </div>
          </div>
        </div>

        <span className="auth-footnote mono">
          Zero-CDN CSP · Keychain/DPAPI token vault · Subscription-verified runtime
        </span>
      </aside>

      <main className="auth-panel-wrap">
        <section className="auth-card">
          <div className="auth-row">
            <div className="brand-inline">
              <CodeClapMark />
              <CodeClapWordmark />
            </div>
            <span className="pill mono">{bridge ? "Desktop App" : "Studio Preview"}</span>
          </div>

          {lockedEntitlement ? (
            <>
              <h2>Subscription Required</h2>
              <p className="auth-card-sub">
                Your CodeClap account is signed in, but an active, payment-confirmed subscription is
                required to unlock CodeClap Studio services.
              </p>
              <div className="alert alert-warn" role="alert">
                {lockedEntitlement.notification_message ||
                  "Your CodeClap subscription has ended or is awaiting payment confirmation."}
              </div>
              <div className="auth-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    const target = `${normalizeServerUrl(serverUrl)}/site#pricing`;
                    if (bridge) bridge.openExternal(target);
                    else window.open(target, "_blank", "noopener,noreferrer");
                  }}
                >
                  View Plans &amp; Subscribe
                </button>
                <button type="button" className="btn" onClick={onSignOut}>
                  <Icon name="logout" className="icon-svg icon-sm" />
                  Sign Out
                </button>
              </div>
              <p className="auth-footnote">
                Charged billing periods are non-refundable (except where required by law). Once
                confirmed by the payment gateway, services unlock immediately.
              </p>
            </>
          ) : (
            <>
              <h2>Sign in to CodeClap Studio</h2>
              <p className="auth-card-sub">
                Use your CodeClap account with an active subscription to launch the workspace.
              </p>

              <div className="auth-engine-strip">
                <span className="status-item">
                  <span className={`dot ${engineReady ? "dot-ok" : "dot-warn"}`} />
                  {engineReady ? "Engine connected" : "Engine offline"}
                </span>
                {bridge && !engineReady ? (
                  <button type="button" className="btn btn-sm" onClick={onStartEngine}>
                    Start Local Engine
                  </button>
                ) : (
                  <span className="mono">{normalizeServerUrl(serverUrl).replace(/^https?:\/\//, "")}</span>
                )}
              </div>

              <form className="auth-form" onSubmit={handleSignIn} noValidate>
                <label className="field">
                  <span className="field-label">CodeClap Server URL</span>
                  <input
                    className="input mono"
                    type="url"
                    value={serverUrl}
                    onChange={(e) => onServerUrlChange(e.target.value)}
                    placeholder="http://127.0.0.1:8080"
                    autoComplete="url"
                  />
                </label>

                <label className="field">
                  <span className="field-label">Email or phone number</span>
                  <input
                    className="input"
                    type="text"
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="you@company.com"
                    autoComplete="username"
                  />
                </label>

                <label className="field">
                  <span className="field-label">Password</span>
                  <div className="pw-wrap">
                    <input
                      className="input"
                      type={showPw ? "text" : "password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter your password"
                      autoComplete="current-password"
                    />
                    <button
                      type="button"
                      className="pw-toggle"
                      aria-label={showPw ? "Hide password" : "Show password"}
                      onClick={() => setShowPw((v) => !v)}
                    >
                      <Icon name={showPw ? "eye-off" : "eye"} className="icon-svg icon-sm" />
                    </button>
                  </div>
                </label>

                {error ? (
                  <div className="alert alert-danger" role="alert">
                    {error}
                  </div>
                ) : null}

                <button type="submit" className="btn btn-primary btn-lg" disabled={busy}>
                  {busy ? "Verifying subscription…" : "Sign In & Launch Studio"}
                </button>
              </form>

              <p className="auth-footnote">
                Need an account or subscription? Create one on the CodeClap website (7-day free
                trial, cancel anytime before day 7). Remote servers require <code>https://</code>.
              </p>
            </>
          )}
        </section>
      </main>
    </div>
  );
}
