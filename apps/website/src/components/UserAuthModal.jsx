import { useEffect, useState } from "react";
import { apiRequest, setUserCsrfToken } from "../shared/api.js";

function scorePw(pw) {
  let s = 0;
  if (pw.length >= 12) s += 1;
  if (/[a-z]/.test(pw)) s += 1;
  if (/[A-Z]/.test(pw)) s += 1;
  if (/\d/.test(pw)) s += 1;
  if (/[^A-Za-z0-9]/.test(pw)) s += 1;
  return s;
}

export default function UserAuthModal({
  open,
  initialMode = "login",
  reasonText = "",
  onClose,
  onAuthenticated,
}) {
  const [mode, setMode] = useState(initialMode);
  const [displayName, setDisplayName] = useState("");
  const [identifier, setIdentifier] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [terms, setTerms] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setMode(initialMode);
    setError("");
  }, [open, initialMode]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const strength = scorePw(password);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/public/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: identifier.trim(), password }),
      });
      if (!res.ok || !res.data) {
        setError(res.data?.detail || "Invalid credentials.");
        return;
      }
      setUserCsrfToken(res.data.csrf_token || "");
      onAuthenticated(res.data.user);
    } catch (err) {
      setError(`Sign-in error: ${err.message || err}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/public/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          display_name: displayName.trim(),
          email: email.trim() || null,
          phone: phone.trim() || null,
          password,
          accepted_terms: terms,
        }),
      });
      if (!res.ok || !res.data) {
        setError(
          typeof res.data?.detail === "string"
            ? res.data.detail
            : JSON.stringify(res.data?.detail || "Could not create account.")
        );
        return;
      }
      setUserCsrfToken(res.data.csrf_token || "");
      onAuthenticated(res.data.user);
    } catch (err) {
      setError(`Registration error: ${err.message || err}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="modal-backdrop modal-center"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="modal-panel modal-compact"
        role="dialog"
        aria-modal="true"
        aria-labelledby="user-auth-title"
      >
        <div className="modal-header">
          <div>
            <h2 id="user-auth-title">
              {mode === "login" ? "Sign in to Code Sarathi" : "Create your account"}
            </h2>
            <p className="muted">
              {reasonText || "Sign in before subscribing or downloading macOS / Windows software."}
            </p>
          </div>
          <button type="button" className="btn-chip" onClick={onClose} aria-label="Close sign in">
            Close
          </button>
        </div>

        <div className="seg-tabs" role="tablist" aria-label="Account authentication mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "login"}
            className={`seg-tab${mode === "login" ? " is-active" : ""}`}
            onClick={() => {
              setMode("login");
              setError("");
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "register"}
            className={`seg-tab${mode === "register" ? " is-active" : ""}`}
            onClick={() => {
              setMode("register");
              setError("");
            }}
          >
            Create Account
          </button>
        </div>

        {error ? (
          <div className="inline-alert inline-danger" role="alert">
            {error}
          </div>
        ) : null}

        {mode === "login" ? (
          <form className="checkout-form" onSubmit={handleLogin}>
            <div className="field">
              <label htmlFor="u-login-id">Email or Phone Number</label>
              <input
                id="u-login-id"
                type="text"
                autoComplete="username"
                required
                placeholder="you@company.com or +919876543210"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="u-login-pw">Password</label>
              <div className="pw-inline">
                <input
                  id="u-login-pw"
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button type="button" className="btn-chip" onClick={() => setShowPw((v) => !v)}>
                  {showPw ? "Hide" : "Show"}
                </button>
              </div>
            </div>
            <button type="submit" className="btn btn-primary btn-lg" disabled={busy}>
              {busy ? "Signing in…" : "Sign In & Continue"}
            </button>
          </form>
        ) : (
          <form className="checkout-form" onSubmit={handleRegister}>
            <div className="field">
              <label htmlFor="u-reg-name">Full Name</label>
              <input
                id="u-reg-name"
                type="text"
                required
                maxLength={80}
                placeholder="Aarav Mehta"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            </div>
            <div className="form-row-2">
              <div className="field">
                <label htmlFor="u-reg-email">Work Email</label>
                <input
                  id="u-reg-email"
                  type="email"
                  maxLength={160}
                  placeholder="you@company.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="u-reg-phone">Phone (optional)</label>
                <input
                  id="u-reg-phone"
                  type="text"
                  maxLength={24}
                  placeholder="+919876543210"
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                />
              </div>
            </div>
            <div className="field">
              <label htmlFor="u-reg-pw">Password (12+ chars, 3+ character types)</label>
              <input
                id="u-reg-pw"
                type={showPw ? "text" : "password"}
                autoComplete="new-password"
                required
                minLength={12}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <span className="fine-print left">
                Strength: {strength >= 5 ? "Strong" : strength >= 4 ? "Good" : strength >= 3 ? "Fair" : "Weak"} ({strength}/5)
              </span>
            </div>
            <label className="checkbox-row" htmlFor="u-reg-terms">
              <input
                id="u-reg-terms"
                type="checkbox"
                required
                checked={terms}
                onChange={(e) => setTerms(e.target.checked)}
              />
              <span>I agree to the Terms of Service and Privacy Policy.</span>
            </label>
            <button type="submit" className="btn btn-primary btn-lg" disabled={busy}>
              {busy ? "Creating account…" : "Create Account & Continue"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
