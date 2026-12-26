import { useState } from "react";
import { apiRequest, setCsrfToken } from "../shared/api.js";

function passwordScore(pw) {
  let score = 0;
  if (pw.length >= 12) score += 1;
  if (/[a-z]/.test(pw)) score += 1;
  if (/[A-Z]/.test(pw)) score += 1;
  if (/\d/.test(pw)) score += 1;
  if (/[^A-Za-z0-9]/.test(pw)) score += 1;
  return score;
}

export default function AuthGate({ bootstrapInfo, onSignedIn }) {
  const [mode, setMode] = useState("login"); // login | forgot_request | forgot_reset
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [otp, setOtp] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const handleLogin = async (e) => {
    e.preventDefault();
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/admin/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: identifier.trim(), password }),
      });
      if (!res.ok || !res.data) {
        setError(res.data?.detail || "Invalid credentials.");
        return;
      }
      setCsrfToken(res.data.csrf_token || "");
      onSignedIn(res.data.user, res.data.roles || []);
    } catch (err) {
      setError(`Sign-in error: ${err.message || err}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRequestOtp = async (e) => {
    e.preventDefault();
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/admin/auth/forgot-password/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: identifier.trim() }),
      });
      if (!res.ok || !res.data) {
        setError(res.data?.detail || "Unable to send OTP right now.");
        return;
      }
      setNotice(res.data.message);
      setMode("forgot_reset");
    } catch (err) {
      setError(`OTP request failed: ${err.message || err}`);
    } finally {
      setBusy(false);
    }
  };

  const handleResetPassword = async (e) => {
    e.preventDefault();
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/admin/auth/forgot-password/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier: identifier.trim(),
          otp: otp.trim(),
          new_password: newPassword,
        }),
      });
      if (!res.ok || !res.data) {
        setError(
          typeof res.data?.detail === "string"
            ? res.data.detail
            : JSON.stringify(res.data?.detail || "Invalid or expired OTP.")
        );
        return;
      }
      setOtp("");
      setNewPassword("");
      setPassword("");
      setNotice("Password updated and all prior sessions revoked. Please sign in.");
      setMode("login");
    } catch (err) {
      setError(`Password reset failed: ${err.message || err}`);
    } finally {
      setBusy(false);
    }
  };

  const strength = passwordScore(newPassword);

  return (
    <div className="auth-shell">
      <div className="panel auth-card">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              {mode === "login"
                ? "Admin Sign In"
                : mode === "forgot_request"
                  ? "Forgot Password — Request OTP"
                  : "Verify OTP & Set New Password"}
            </h2>
            <p className="hint-text">
              {mode === "login"
                ? "Sign in with your registered email address or phone number."
                : mode === "forgot_request"
                  ? "We'll dispatch a single-use 6-digit OTP to your email or phone."
                  : "Enter the 6-digit OTP and choose a strong password (12+ chars)."}
            </p>
          </div>
          <span className="badge badge-version">RBAC Secured</span>
        </div>

        {bootstrapInfo && !bootstrapInfo.bootstrapped ? (
          <div className="alert alert-warn" role="note">
            No admin account is seeded yet. Set <code>ADMIN_BOOTSTRAP_EMAIL</code> (or{" "}
            <code>ADMIN_BOOTSTRAP_PHONE</code>) and a strong <code>ADMIN_BOOTSTRAP_PASSWORD</code>{" "}
            (12+ chars) in your environment, then restart — zero default passwords are shipped.
          </div>
        ) : null}

        {error ? (
          <div className="alert alert-danger" role="alert">
            {error}
          </div>
        ) : null}
        {notice ? (
          <div className="alert alert-ok" role="status">
            {notice}
          </div>
        ) : null}

        {mode === "login" ? (
          <form className="auth-form" onSubmit={handleLogin}>
            <div className="field">
              <label htmlFor="auth-identifier">Email or Phone Number</label>
              <input
                id="auth-identifier"
                type="text"
                autoComplete="username"
                required
                placeholder="admin@company.com or +919876543210"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="auth-password">Password</label>
              <div className="pw-row">
                <input
                  id="auth-password"
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowPw((v) => !v)}
                >
                  {showPw ? "Hide" : "Show"}
                </button>
              </div>
            </div>
            <div className="auth-actions">
              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setError("");
                  setNotice("");
                  setMode("forgot_request");
                }}
              >
                Forgot password? (Email / Phone OTP)
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? "Signing in…" : "Sign In"}
              </button>
            </div>
          </form>
        ) : null}

        {mode === "forgot_request" ? (
          <form className="auth-form" onSubmit={handleRequestOtp}>
            <div className="field">
              <label htmlFor="otp-identifier">Registered Email or Phone Number</label>
              <input
                id="otp-identifier"
                type="text"
                required
                placeholder="admin@company.com or +919876543210"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
              />
            </div>
            {bootstrapInfo && !bootstrapInfo.otp_provider_configured ? (
              <p className="hint-text">
                Note: Configure <code>ADMIN_OTP_WEBHOOK_URL</code> (HTTPS email/SMS gateway) for
                live OTP delivery. Local dev can opt in to server-log OTP via{" "}
                <code>ADMIN_OTP_DEBUG_LOG=true</code>.
              </p>
            ) : null}
            <div className="auth-actions">
              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setError("");
                  setNotice("");
                  setMode("login");
                }}
              >
                Back to Sign In
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? "Sending OTP…" : "Send 6-Digit OTP"}
              </button>
            </div>
          </form>
        ) : null}

        {mode === "forgot_reset" ? (
          <form className="auth-form" onSubmit={handleResetPassword}>
            <div className="field">
              <label htmlFor="reset-identifier">Email or Phone Number</label>
              <input
                id="reset-identifier"
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="reset-otp">6-Digit OTP</label>
              <input
                id="reset-otp"
                type="text"
                inputMode="numeric"
                maxLength={6}
                pattern="\d{6}"
                required
                placeholder="123456"
                value={otp}
                onChange={(e) => setOtp(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="reset-new-pw">New Password (12+ chars, 3+ types)</label>
              <input
                id="reset-new-pw"
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <span className="hint-text">
                Strength: {strength >= 5 ? "Strong" : strength >= 4 ? "Good" : strength >= 3 ? "Fair" : "Weak"} ({strength}/5)
              </span>
            </div>
            <div className="auth-actions">
              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setError("");
                  setMode("forgot_request");
                }}
              >
                Resend OTP
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? "Updating…" : "Reset Password"}
              </button>
            </div>
          </form>
        ) : null}
      </div>
    </div>
  );
}
