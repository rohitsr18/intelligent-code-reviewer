import { useState } from "react";
import { apiRequest } from "../../shared/api.js";

function extractError(data, status, fallback) {
  const detail = data?.detail;
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail) && detail[0]?.msg) return detail[0].msg;
  return `${fallback} (HTTP ${status})`;
}

export default function AccountContactCard({ user, onUpdated }) {
  const [phoneInput, setPhoneInput] = useState("");
  const [editing, setEditing] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  const hasPhone = Boolean(user?.phone_masked);
  const hasOtherSignIn = Boolean(
    user?.email || (user?.auth_providers || []).some((p) => p !== "password")
  );
  const providers = Array.isArray(user?.auth_providers) ? user.auth_providers : [];

  const handleSave = async (e) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/public/auth/phone", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone: phoneInput.trim() }),
      });
      if (!res.ok || !res.data) {
        setErr(extractError(res.data, res.status, "Could not update phone number"));
        return;
      }
      setPhoneInput("");
      setEditing(false);
      setConfirmRemove(false);
      setMsg(res.data.message || "Phone number updated successfully.");
      if (onUpdated) await onUpdated(res.data.user);
    } catch (e2) {
      setErr(`Phone update failed: ${e2.message || e2}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    setErr("");
    setMsg("");
    setBusy(true);
    try {
      const res = await apiRequest("/api/v1/public/auth/phone", { method: "DELETE" });
      if (!res.ok || !res.data) {
        setErr(extractError(res.data, res.status, "Could not remove phone number"));
        return;
      }
      setEditing(false);
      setConfirmRemove(false);
      setMsg(res.data.message || "Phone number removed from your account.");
      if (onUpdated) await onUpdated(res.data.user);
    } catch (e2) {
      setErr(`Phone removal failed: ${e2.message || e2}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="account-security-box">
      <div className="members-head">
        <div>
          <span className="section-kicker">Profile &amp; Contact</span>
          <p className="muted">
            Your email ID is locked for account integrity. Phone numbers must be unique across all
            CodeClap accounts.
          </p>
        </div>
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

      <div className="contact-grid">
        <div className="field">
          <label htmlFor="acct-email-ro">Email ID</label>
          <input
            id="acct-email-ro"
            type="email"
            value={user?.email || "Not set"}
            readOnly
            disabled
          />
          <span className="fine-print left">Email ID is permanent and cannot be changed.</span>
        </div>

        <div className="field">
          <label htmlFor="acct-phone-ro">Phone Number</label>
          <div className="contact-phone-row">
            <input
              id="acct-phone-ro"
              type="text"
              value={user?.phone_masked || "Not added"}
              readOnly
              disabled
            />
            <button
              type="button"
              className="btn btn-outline btn-sm"
              disabled={busy}
              onClick={() => {
                setEditing((v) => !v);
                setConfirmRemove(false);
                setErr("");
                setMsg("");
              }}
            >
              {editing ? "Cancel" : hasPhone ? "Update" : "Add Phone"}
            </button>
            {hasPhone && hasOtherSignIn ? (
              <button
                type="button"
                className="btn btn-outline btn-sm"
                disabled={busy}
                onClick={() => {
                  setConfirmRemove((v) => !v);
                  setEditing(false);
                  setErr("");
                  setMsg("");
                }}
              >
                Remove
              </button>
            ) : null}
          </div>
          <span className="fine-print left">
            {hasPhone && !hasOtherSignIn
              ? "Required while phone is your sole sign-in identifier."
              : "Remove a phone number before linking it to another account."}
          </span>
        </div>
      </div>

      {editing ? (
        <form className="contact-phone-form" onSubmit={handleSave}>
          <input
            type="tel"
            autoComplete="tel"
            required
            maxLength={24}
            aria-label="New phone number in international format"
            placeholder="+1 415 555 0199"
            value={phoneInput}
            disabled={busy}
            onChange={(e) => setPhoneInput(e.target.value)}
          />
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            {busy ? "Saving…" : "Save Phone"}
          </button>
        </form>
      ) : null}

      {confirmRemove ? (
        <div
          className="inline-alert inline-warn"
          role="alertdialog"
          aria-label="Confirm phone removal"
        >
          <div className="members-head">
            <span>Remove {user.phone_masked} from your account? It will become available for other accounts.</span>
            <div className="acct-btn-row">
              <button
                type="button"
                className="btn btn-outline btn-sm"
                disabled={busy}
                onClick={() => setConfirmRemove(false)}
              >
                Keep
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy}
                onClick={handleRemove}
              >
                {busy ? "Removing…" : "Confirm Remove"}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {providers.length > 0 ? (
        <div className="acct-linked-block">
          <span className="control-label">Connected sign-in methods</span>
          <div className="auth-methods-row" aria-label="Linked sign-in methods">
            {providers.map((m) => (
              <span key={m} className="card-brand-chip mono">
                {m === "google"
                  ? "Google / Gmail"
                  : m === "github"
                    ? "GitHub"
                    : m === "apple"
                      ? "Apple"
                      : "Password"}
              </span>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}
