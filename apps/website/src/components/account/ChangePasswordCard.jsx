import { useMemo, useState } from "react";
import { apiRequest, setUserCsrfToken } from "../../shared/api.js";
import { PasswordField } from "../UserAuthModal.jsx";

function extractApiError(data, status, fallback) {
  const detail = data?.detail;
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail) && detail[0]?.msg) return detail[0].msg;
  return `${fallback} (HTTP ${status})`;
}

function analyzePassword(pw, currentPw, hasPassword) {
  const hasLen = pw.length >= 12 && pw.length <= 128;
  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasDigit = /\d/.test(pw);
  const hasSymbol = /[^A-Za-z0-9]/.test(pw);
  const classesMet = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  const hasClasses = classesMet >= 3;
  const isDifferent = !hasPassword || !currentPw || pw !== currentPw;

  let strength = 0;
  if (pw.length > 0) {
    if (pw.length >= 8) strength = 1;
    if (hasLen && classesMet >= 2) strength = 2;
    if (hasLen && classesMet >= 3) strength = 3;
    if (pw.length >= 14 && classesMet === 4) strength = 4;
  }
  const labels = ["", "Weak", "Fair", "Good", "Strong"];
  return {
    hasLen,
    hasLower,
    hasUpper,
    hasDigit,
    hasSymbol,
    classesMet,
    hasClasses,
    isDifferent,
    strength,
    strengthLabel: labels[strength] || "",
    valid: hasLen && hasClasses && isDifferent,
  };
}

export default function ChangePasswordCard({ user, onChanged }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  const hasPassword = Boolean(user?.has_password);
  const analysis = useMemo(
    () => analyzePassword(newPassword, currentPassword, hasPassword),
    [newPassword, currentPassword, hasPassword]
  );
  const mismatch = confirmPassword.length > 0 && newPassword !== confirmPassword;
  const canSubmit =
    !busy &&
    (!hasPassword || currentPassword.length > 0) &&
    analysis.valid &&
    confirmPassword.length > 0 &&
    !mismatch;

  const updateCaps = (e) => {
    if (typeof e.getModifierState === "function") {
      setCapsLockOn(e.getModifierState("CapsLock"));
    }
  };

  const resetForm = () => {
    setCurrentPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setShowCurrent(false);
    setShowNew(false);
    setShowConfirm(false);
    setCapsLockOn(false);
    setTouched(false);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setTouched(true);
    setErr("");
    setMsg("");

    if (hasPassword && !currentPassword) {
      setErr("Enter your current password to verify your identity.");
      return;
    }
    if (!analysis.hasLen) {
      setErr("New password must be between 12 and 128 characters.");
      return;
    }
    if (!analysis.hasClasses) {
      setErr("Include at least 3 of: lowercase, uppercase, number, and symbol.");
      return;
    }
    if (!analysis.isDifferent) {
      setErr("New password must be different from your current password.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setErr("New passwords do not match.");
      return;
    }

    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/public/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: hasPassword ? currentPassword : null,
          new_password: newPassword,
          confirm_password: confirmPassword,
        }),
      });
      if (!res.ok || !res.data) {
        setErr(extractApiError(res.data, res.status, "Could not update password"));
        return;
      }
      if (res.data.csrf_token) setUserCsrfToken(res.data.csrf_token);
      resetForm();
      setMsg(res.data.message || "Password updated successfully.");
      if (onChanged) await onChanged(res.data.user);
    } catch (e2) {
      setErr(`Password update failed: ${e2.message || e2}`);
    } finally {
      setBusy(false);
    }
  };

  const meterTone =
    analysis.strength >= 4
      ? "is-strong"
      : analysis.strength === 3
        ? "is-good"
        : analysis.strength === 2
          ? "is-fair"
          : analysis.strength === 1
            ? "is-weak"
            : "";

  return (
    <div className="account-security-box">
      <div className="members-head">
        <div>
          <span className="section-kicker">
            {hasPassword ? "Change Password" : "Set Account Password"}
          </span>
          <p className="muted">
            {hasPassword
              ? "Use a unique password you do not reuse anywhere else."
              : "Add a direct password alongside your connected sign-in provider."}
          </p>
        </div>
        {hasPassword ? <span className="status-badge status-active">Password enabled</span> : null}
      </div>

      {err ? (
        <div className="inline-alert inline-danger" role="alert">
          {err}
        </div>
      ) : null}
      {msg ? (
        <div className="inline-alert inline-ok" role="status">
          {msg}
        </div>
      ) : null}
      {capsLockOn ? (
        <div className="pw-caps-warn" role="status" aria-live="polite">
          Caps Lock is turned on.
        </div>
      ) : null}

      <form className="checkout-form" onSubmit={handleSubmit} noValidate>
        {hasPassword ? (
          <div className="field">
            <label htmlFor="acct-cur-pw">Current password</label>
            <PasswordField
              id="acct-cur-pw"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              visible={showCurrent}
              onToggleVisible={() => setShowCurrent((v) => !v)}
              onKeyDown={updateCaps}
              onKeyUp={updateCaps}
              onBlur={() => setCapsLockOn(false)}
              autoComplete="current-password"
              placeholder="Enter your current password"
              ariaInvalid={touched && !currentPassword}
              toggleLabel="current password"
            />
          </div>
        ) : null}

        <div className="field">
          <label htmlFor="acct-new-pw">New password</label>
          <PasswordField
            id="acct-new-pw"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            visible={showNew}
            onToggleVisible={() => setShowNew((v) => !v)}
            onKeyDown={updateCaps}
            onKeyUp={updateCaps}
            onBlur={() => setCapsLockOn(false)}
            autoComplete="new-password"
            minLength={12}
            placeholder="At least 12 characters"
            ariaInvalid={touched && !analysis.valid}
            ariaDescribedBy="acct-pw-rules"
            toggleLabel="new password"
          />

          <div className="pw-meter-wrap" aria-live="polite">
            <div className="pw-meter" aria-hidden="true">
              {[1, 2, 3, 4].map((seg) => (
                <span
                  key={seg}
                  className={`pw-meter-bar${analysis.strength >= seg ? ` ${meterTone}` : ""}`}
                />
              ))}
            </div>
            {analysis.strengthLabel ? (
              <span className={`pw-meter-label ${meterTone}`}>{analysis.strengthLabel}</span>
            ) : null}
          </div>

          <ul id="acct-pw-rules" className="pw-rules-list" aria-label="Password requirements">
            <li className={`pw-rule${analysis.hasLen ? " is-met" : ""}`}>
              <span className="pw-rule-mark" aria-hidden="true">
                {analysis.hasLen ? "✓" : "○"}
              </span>
              <span>12–128 characters</span>
            </li>
            <li className={`pw-rule${analysis.hasClasses ? " is-met" : ""}`}>
              <span className="pw-rule-mark" aria-hidden="true">
                {analysis.hasClasses ? "✓" : "○"}
              </span>
              <span>At least 3 of 4 character types ({analysis.classesMet}/4)</span>
            </li>
            {hasPassword && currentPassword ? (
              <li className={`pw-rule${analysis.isDifferent ? " is-met" : ""}`}>
                <span className="pw-rule-mark" aria-hidden="true">
                  {analysis.isDifferent ? "✓" : "○"}
                </span>
                <span>Different from current password</span>
              </li>
            ) : null}
          </ul>

          <div className="pw-rule-chips" aria-hidden="true">
            <span className={`pw-chip${analysis.hasLower ? " is-met" : ""}`}>a–z</span>
            <span className={`pw-chip${analysis.hasUpper ? " is-met" : ""}`}>A–Z</span>
            <span className={`pw-chip${analysis.hasDigit ? " is-met" : ""}`}>0–9</span>
            <span className={`pw-chip${analysis.hasSymbol ? " is-met" : ""}`}>!@#</span>
          </div>
        </div>

        <div className="field">
          <label htmlFor="acct-confirm-pw">Confirm new password</label>
          <PasswordField
            id="acct-confirm-pw"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            visible={showConfirm}
            onToggleVisible={() => setShowConfirm((v) => !v)}
            onKeyDown={updateCaps}
            onKeyUp={updateCaps}
            onBlur={() => setCapsLockOn(false)}
            autoComplete="new-password"
            minLength={12}
            placeholder="Re-enter your new password"
            ariaInvalid={mismatch}
            ariaDescribedBy="acct-pw-match"
            toggleLabel="confirm new password"
          />
          <span
            id="acct-pw-match"
            aria-live="polite"
            className={`pw-match-hint ${
              !confirmPassword ? "" : mismatch ? "pw-match-err" : "pw-match-ok"
            }`}
          >
            {!confirmPassword
              ? ""
              : mismatch
                ? "Passwords do not match"
                : "Passwords match"}
          </span>
        </div>

        <div className="pw-security-note">
          Saving rotates your current session token and signs out all other active devices
          automatically.
        </div>

        <div className="acct-btn-row">
          <button type="submit" className="btn btn-primary btn-sm" disabled={!canSubmit}>
            {busy ? "Updating…" : hasPassword ? "Update Password" : "Save Password"}
          </button>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            disabled={busy || (!currentPassword && !newPassword && !confirmPassword)}
            onClick={() => {
              resetForm();
              setErr("");
              setMsg("");
            }}
          >
            Clear
          </button>
        </div>
      </form>
    </div>
  );
}
