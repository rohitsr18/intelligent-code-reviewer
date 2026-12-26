import { useEffect, useRef, useState } from "react";
import { apiRequest, setUserCsrfToken } from "../shared/api.js";

function EyeIcon({ visible }) {
  if (visible) {
    return (
      <svg
        className="pw-icon"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M17.94 17.94A10.94 10.94 0 0 1 12 20c-7 0-11-8-11-8a21.77 21.77 0 0 1 5.06-5.94" />
        <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a21.8 21.8 0 0 1-2.16 3.19" />
        <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24" />
        <line x1="1" y1="1" x2="23" y2="23" />
      </svg>
    );
  }
  return (
    <svg
      className="pw-icon"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8Z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export function PasswordField({
  id,
  value,
  onChange,
  visible,
  onToggleVisible,
  autoComplete,
  minLength,
  maxLength = 128,
  required = true,
  placeholder,
  ariaInvalid,
  ariaDescribedBy,
  inputRef,
  onKeyDown,
  onKeyUp,
  onBlur,
  toggleLabel = "password",
}) {
  const actionLabel = visible ? `Hide ${toggleLabel}` : `Show ${toggleLabel}`;
  return (
    <div className="pw-field">
      <input
        ref={inputRef}
        id={id}
        type={visible ? "text" : "password"}
        autoComplete={autoComplete}
        required={required}
        minLength={minLength}
        maxLength={maxLength}
        placeholder={placeholder}
        aria-invalid={ariaInvalid || undefined}
        aria-describedby={ariaDescribedBy || undefined}
        value={value}
        onChange={onChange}
        onKeyDown={onKeyDown}
        onKeyUp={onKeyUp}
        onBlur={onBlur}
      />
      <button
        type="button"
        className="pw-toggle-btn"
        aria-label={actionLabel}
        title={actionLabel}
        aria-pressed={visible}
        onClick={onToggleVisible}
      >
        <EyeIcon visible={visible} />
      </button>
    </div>
  );
}

export function scorePw(pw) {
  let s = 0;
  if (pw.length >= 12) s += 1;
  if (/[a-z]/.test(pw)) s += 1;
  if (/[A-Z]/.test(pw)) s += 1;
  if (/\d/.test(pw)) s += 1;
  if (/[^A-Za-z0-9]/.test(pw)) s += 1;
  return s;
}

const DEFAULT_PROVIDERS = [
  { id: "github", label: "GitHub", configured: false },
  { id: "google", label: "Google / Gmail", configured: false },
  { id: "apple", label: "Apple", configured: false },
];

function ProviderIcon({ id }) {
  if (id === "github") {
    return (
      <svg className="oauth-icon" viewBox="0 0 24 24" aria-hidden="true">
        <path
          fill="currentColor"
          d="M12 2C6.48 2 2 6.58 2 12.23c0 4.52 2.87 8.35 6.84 9.7.5.1.68-.22.68-.49 0-.24-.01-.88-.01-1.72-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.49-1.11-1.49-.91-.64.07-.62.07-.62 1 .07 1.53 1.06 1.53 1.06.9 1.56 2.35 1.11 2.92.85.09-.66.35-1.11.63-1.37-2.22-.26-4.56-1.14-4.56-5.07 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.27 2.75 1.05A9.3 9.3 0 0 1 12 6.84c.85 0 1.71.12 2.51.35 1.91-1.32 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.94-2.34 4.81-4.57 5.06.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.81 0 .27.18.6.69.49A10.22 10.22 0 0 0 22 12.23C22 6.58 17.52 2 12 2Z"
        />
      </svg>
    );
  }
  if (id === "google") {
    return (
      <svg className="oauth-icon" viewBox="0 0 24 24" aria-hidden="true">
        <path
          fill="#4285F4"
          d="M21.8 12.23c0-.72-.06-1.41-.18-2.07H12v3.92h5.5a4.7 4.7 0 0 1-2.04 3.09v2.56h3.3c1.93-1.82 3.04-4.5 3.04-7.5Z"
        />
        <path
          fill="#34A853"
          d="M12 22c2.76 0 5.08-.93 6.77-2.51l-3.3-2.56c-.92.62-2.09.99-3.47.99-2.66 0-4.92-1.83-5.73-4.29H2.86v2.64A10 10 0 0 0 12 22Z"
        />
        <path
          fill="#FBBC05"
          d="M6.27 13.63a6.03 6.03 0 0 1 0-3.26V7.73H2.86a10 10 0 0 0 0 8.54l3.41-2.64Z"
        />
        <path
          fill="#EA4335"
          d="M12 6.08c1.5 0 2.85.53 3.91 1.56l2.93-2.93C17.07 3.04 14.76 2 12 2a10 10 0 0 0-9.14 5.73l3.41 2.64c.81-2.46 3.07-4.29 5.73-4.29Z"
        />
      </svg>
    );
  }
  return (
    <svg className="oauth-icon" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="currentColor"
        d="M16.37 12.64c-.02-2.2 1.8-3.26 1.88-3.31-1.03-1.5-2.62-1.7-3.18-1.72-1.35-.14-2.64.8-3.32.8-.69 0-1.74-.78-2.86-.76-1.47.02-2.83.86-3.59 2.18-1.53 2.65-.39 6.57 1.1 8.72.73 1.05 1.59 2.23 2.73 2.19 1.1-.04 1.52-.71 2.85-.71 1.32 0 1.7.71 2.86.69 1.18-.02 1.93-1.07 2.65-2.13.84-1.22 1.18-2.4 1.2-2.46-.03-.01-2.3-.88-2.32-3.49ZM14.17 6.1c.6-.73 1.01-1.75.9-2.76-.87.03-1.93.58-2.55 1.31-.56.65-1.05 1.69-.92 2.68.97.08 1.97-.5 2.57-1.23Z"
      />
    </svg>
  );
}

export default function UserAuthModal({
  open,
  initialMode = "login",
  reasonText = "",
  initialError = "",
  onClose,
  onAuthenticated,
}) {
  const [mode, setMode] = useState(initialMode);
  const [providers, setProviders] = useState(DEFAULT_PROVIDERS);
  const [displayName, setDisplayName] = useState("");
  const [identifier, setIdentifier] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [showConfirmPw, setShowConfirmPw] = useState(false);
  const confirmRef = useRef(null);
  const [terms, setTerms] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(initialError);

  const resetPasswords = () => {
    setPassword("");
    setConfirmPassword("");
    setShowPw(false);
    setShowConfirmPw(false);
  };

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError("");
    resetPasswords();
  };

  useEffect(() => {
    if (!open) {
      resetPasswords();
      return undefined;
    }
    setMode(initialMode);
    setError(initialError || "");
    let active = true;
    apiRequest("/api/v1/public/auth/providers")
      .then((res) => {
        if (active && res.ok && Array.isArray(res.data?.providers)) {
          setProviders(res.data.providers);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [open, initialMode, initialError]);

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
  const hasConfirmInput = confirmPassword.length > 0;
  const passwordsMatch = hasConfirmInput && password === confirmPassword;
  const passwordsMismatch = hasConfirmInput && password !== confirmPassword;
  const anyUnconfigured = providers.some((p) => !p.configured);

  const startSocialAuth = (prov) => {
    setError("");
    if (!prov.configured) {
      setError(`${prov.label} OAuth is not configured on this server yet.`);
      return;
    }
    const targetMode = mode === "register" ? "signup" : "login";
    window.location.assign(
      `/api/v1/public/auth/oauth/${encodeURIComponent(prov.id)}/start?mode=${targetMode}`
    );
  };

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
    if (password !== confirmPassword) {
      setError("Passwords do not match. Please re-enter your confirmation password.");
      confirmRef.current?.focus();
      return;
    }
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
          confirm_password: confirmPassword,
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
              {mode === "login" ? "Sign in to CodeClap" : "Create your account"}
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
            onClick={() => switchMode("login")}
          >
            Sign In
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "register"}
            className={`seg-tab${mode === "register" ? " is-active" : ""}`}
            onClick={() => switchMode("register")}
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
              <PasswordField
                id="u-login-pw"
                autoComplete="current-password"
                value={password}
                visible={showPw}
                onToggleVisible={() => setShowPw((v) => !v)}
                onChange={(e) => setPassword(e.target.value)}
              />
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
              <PasswordField
                id="u-reg-pw"
                autoComplete="new-password"
                minLength={12}
                value={password}
                visible={showPw}
                onToggleVisible={() => setShowPw((v) => !v)}
                onChange={(e) => setPassword(e.target.value)}
                ariaDescribedBy="u-reg-pw-strength"
              />
              <span id="u-reg-pw-strength" className="fine-print left" aria-live="polite">
                Strength: {strength >= 5 ? "Strong" : strength >= 4 ? "Good" : strength >= 3 ? "Fair" : "Weak"} ({strength}/5)
              </span>
            </div>
            <div className="field">
              <label htmlFor="u-reg-pw-confirm">Confirm Password</label>
              <PasswordField
                inputRef={confirmRef}
                id="u-reg-pw-confirm"
                autoComplete="new-password"
                minLength={12}
                value={confirmPassword}
                visible={showConfirmPw}
                onToggleVisible={() => setShowConfirmPw((v) => !v)}
                onChange={(e) => setConfirmPassword(e.target.value)}
                ariaInvalid={passwordsMismatch}
                ariaDescribedBy={hasConfirmInput ? "u-reg-pw-match" : undefined}
                toggleLabel="confirm password"
              />
              {hasConfirmInput ? (
                <span
                  id="u-reg-pw-match"
                  className={`pw-match-hint ${passwordsMatch ? "pw-match-ok" : "pw-match-err"}`}
                  role="status"
                  aria-live="polite"
                >
                  {passwordsMatch ? "Passwords match." : "Passwords do not match."}
                </span>
              ) : null}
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

        <div className="auth-divider" role="separator">
          <span>{mode === "login" ? "or sign in with" : "or sign up with"}</span>
        </div>

        <div className="oauth-icons-row" role="group" aria-label="Social authentication options">
          {providers.map((prov) => {
            const actionWord = mode === "login" ? "Sign in with" : "Sign up with";
            const statusSuffix = prov.configured ? "" : " (not configured on server)";
            return (
              <button
                key={prov.id}
                type="button"
                className="oauth-icon-btn"
                disabled={busy || !prov.configured}
                aria-label={`${actionWord} ${prov.label}${statusSuffix}`}
                title={`${actionWord} ${prov.label}${statusSuffix}`}
                onClick={() => startSocialAuth(prov)}
              >
                <ProviderIcon id={prov.id} />
              </button>
            );
          })}
        </div>
        <p className="oauth-note oauth-note-center">
          {mode === "login"
            ? "Existing accounts only — sign up first to link GitHub, Google, or Apple."
            : "Creates a new account with your verified GitHub, Google, or Apple email."}
          {anyUnconfigured ? " Server OAuth keys not set up yet." : ""}
        </p>
      </div>
    </div>
  );
}
