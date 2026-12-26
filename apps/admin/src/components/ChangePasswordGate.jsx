import { useState } from "react";
import { apiRequest, setCsrfToken } from "../shared/api.js";
import { CodeClapMark } from "./CodeClapLogo.jsx";

export default function ChangePasswordGate({
  user,
  forced = false,
  maxAgeDays = 45,
  onChanged,
  onCancel,
  onSignOut,
}) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const checks = [
    { ok: newPassword.length >= 12 && newPassword.length <= 128, label: "12–128 characters" },
    { ok: /[a-z]/.test(newPassword), label: "At least 1 lowercase letter (a–z)" },
    { ok: /[A-Z]/.test(newPassword), label: "At least 1 uppercase letter (A–Z)" },
    { ok: /\d/.test(newPassword), label: "At least 1 number (0–9)" },
    { ok: /[^A-Za-z0-9]/.test(newPassword), label: "At least 1 symbol (!@#$…)" },
    {
      ok: Boolean(newPassword) && newPassword !== currentPassword,
      label: "Different from temporary/current password",
    },
    {
      ok: Boolean(confirmPassword) && newPassword === confirmPassword,
      label: "Confirmation matches new password",
    },
  ];
  const allValid = Boolean(currentPassword) && checks.every((c) => c.ok);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (!allValid) {
      setError("Please satisfy every password security requirement below.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest("/api/v1/admin/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      if (!res.ok || !res.data?.user) {
        setError(res.data?.detail || `Password update failed (HTTP ${res.status}).`);
        return;
      }
      if (res.data.csrf_token) setCsrfToken(res.data.csrf_token);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      onChanged(res.data.user);
    } catch (err) {
      setError(`Network error: ${err.message || err}`);
    } finally {
      setSubmitting(false);
    }
  };

  const title = user?.must_change_password
    ? "Change Temporary Password"
    : user?.password_expired
      ? "Password Expired — Rotation Required"
      : "Change Password";

  const lead = user?.must_change_password
    ? `Signed in as ${user?.email}. Replace your temporary password with a strong password before accessing the console. Passwords expire every ${maxAgeDays} days.`
    : user?.password_expired
      ? `Your password reached the ${maxAgeDays}-day expiration limit. Set a new strong password to restore access.`
      : `Update your password for ${user?.email}. New passwords remain valid for ${maxAgeDays} days and cannot reuse your last 5 passwords.`;

  return (
    <div className="auth-shell-bg">
      <div className="panel pw-gate-card" role="dialog" aria-modal="true" aria-labelledby="pw-gate-title">
        <div className="brand">
          <CodeClapMark className="brand-svg" />
          <div>
            <h1 id="pw-gate-title" className="brand-title">
              {title}
            </h1>
            <p className="brand-subtitle">Mandatory {maxAgeDays}-Day Password Security Policy</p>
          </div>
        </div>

        <p className="alert alert-warn">{lead}</p>
        {error ? (
          <div className="alert alert-danger" role="alert">
            {error}
          </div>
        ) : null}

        <form className="auth-form" onSubmit={handleSubmit}>
          <div className="field">
            <label htmlFor="pw-current">
              {user?.must_change_password ? "Temporary Password" : "Current Password"}
            </label>
            <input
              id="pw-current"
              type={showPw ? "text" : "password"}
              required
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="pw-new">New Strong Password</label>
            <div className="pw-row">
              <input
                id="pw-new"
                type={showPw ? "text" : "password"}
                required
                minLength={12}
                maxLength={128}
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <button type="button" className="btn btn-sm" onClick={() => setShowPw((s) => !s)}>
                {showPw ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="pw-confirm">Confirm New Password</label>
            <input
              id="pw-confirm"
              type={showPw ? "text" : "password"}
              required
              minLength={12}
              maxLength={128}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
            />
          </div>

          <ul className="pw-checklist" aria-label="Password strength checklist">
            {checks.map((c) => (
              <li key={c.label} className={c.ok ? "check-ok" : "check-wait"}>
                {c.ok ? "✓ " : "○ "}
                {c.label}
              </li>
            ))}
          </ul>

          <div className="auth-actions">
            <div className="meta-chips">
              {!forced && onCancel ? (
                <button type="button" className="btn btn-sm" onClick={onCancel}>
                  Back
                </button>
              ) : null}
              <button type="button" className="btn btn-sm btn-danger" onClick={onSignOut}>
                Sign Out
              </button>
            </div>
            <button type="submit" className="btn btn-primary" disabled={submitting || !allValid}>
              {submitting ? "Updating…" : "Save New Password"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
