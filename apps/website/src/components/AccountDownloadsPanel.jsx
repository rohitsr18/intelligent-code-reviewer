import { useCallback, useEffect, useState } from "react";
import { apiRequest, setUserCsrfToken } from "../shared/api.js";
import { fmtMoney } from "../shared/format.js";
import { CardBrandLogo } from "./CardBrandLogo.jsx";
import { PasswordField, scorePw } from "./UserAuthModal.jsx";

function AccountContactCard({ user, onUpdated }) {
  const [phoneInput, setPhoneInput] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  const hasPhone = Boolean(user?.phone_masked);
  const hasOtherSignIn = Boolean(
    user?.email || (user?.auth_providers || []).some((p) => p !== "password")
  );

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
        const detail = res.data?.detail;
        setErr(
          typeof detail === "string"
            ? detail
            : Array.isArray(detail) && detail[0]?.msg
              ? detail[0].msg
              : `Could not update phone number (HTTP ${res.status})`
        );
        return;
      }
      setPhoneInput("");
      setEditing(false);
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
        setErr(res.data?.detail || `Could not remove phone number (HTTP ${res.status})`);
        return;
      }
      setEditing(false);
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
          <span className="section-kicker">Account Contact Details</span>
          <p className="muted">
            Your email ID is locked and cannot be changed. Phone numbers must be unique across all
            accounts.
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
          <label htmlFor="acct-email-ro">Email ID (locked)</label>
          <input
            id="acct-email-ro"
            type="email"
            value={user?.email || "Not set"}
            readOnly
            disabled
          />
          <span className="fine-print left">Email ID cannot be changed.</span>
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
                onClick={handleRemove}
              >
                Remove
              </button>
            ) : null}
          </div>
          {hasPhone && !hasOtherSignIn ? (
            <span className="fine-print left">
              Your phone number is your only sign-in identifier, so it cannot be removed.
            </span>
          ) : (
            <span className="fine-print left">
              Remove a phone number before adding it to a different account.
            </span>
          )}
        </div>
      </div>
      {editing ? (
        <form className="contact-phone-form" onSubmit={handleSave}>
          <input
            type="tel"
            required
            maxLength={24}
            aria-label="New phone number"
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
    </div>
  );
}

function ChangePasswordCard({ user, onChanged }) {
  const [open, setOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  const hasPassword = Boolean(user?.has_password);
  const strength = scorePw(newPassword);
  const mismatch = confirmPassword.length > 0 && newPassword !== confirmPassword;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setErr("");
    setMsg("");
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
        const detail = res.data?.detail;
        setErr(
          typeof detail === "string"
            ? detail
            : Array.isArray(detail) && detail[0]?.msg
              ? detail[0].msg
              : `Could not update password (HTTP ${res.status})`
        );
        return;
      }
      if (res.data.csrf_token) setUserCsrfToken(res.data.csrf_token);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setShowCurrent(false);
      setShowNew(false);
      setShowConfirm(false);
      setMsg(res.data.message || "Password updated successfully.");
      if (onChanged) await onChanged(res.data.user);
    } catch (e2) {
      setErr(`Password update failed: ${e2.message || e2}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="account-security-box">
      <div className="members-head">
        <div>
          <span className="section-kicker">Account Security</span>
          <p className="muted">
            {hasPassword
              ? "Change your password anytime. Other active sessions are signed out automatically."
              : "Set a password to sign in directly alongside your connected OAuth login."}
          </p>
        </div>
        <button
          type="button"
          className="btn btn-outline btn-sm"
          aria-expanded={open}
          onClick={() => {
            setOpen((v) => !v);
            setErr("");
            setMsg("");
          }}
        >
          {open ? "Close" : hasPassword ? "Change Password" : "Set Password"}
        </button>
      </div>
      {msg ? (
        <div className="inline-alert inline-ok" role="status">
          {msg}
        </div>
      ) : null}
      {open ? (
        <form className="checkout-form" onSubmit={handleSubmit}>
          {err ? (
            <div className="inline-alert inline-danger" role="alert">
              {err}
            </div>
          ) : null}
          {hasPassword ? (
            <div className="field">
              <label htmlFor="acct-cur-pw">Current Password</label>
              <PasswordField
                id="acct-cur-pw"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                visible={showCurrent}
                onToggleVisible={() => setShowCurrent((v) => !v)}
                autoComplete="current-password"
                placeholder="Enter current password"
                toggleLabel="current password"
              />
            </div>
          ) : null}
          <div className="form-row-2">
            <div className="field">
              <label htmlFor="acct-new-pw">New Password</label>
              <PasswordField
                id="acct-new-pw"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                visible={showNew}
                onToggleVisible={() => setShowNew((v) => !v)}
                autoComplete="new-password"
                minLength={12}
                placeholder="Min 12 chars (A-Z, a-z, 0-9, symbol)"
                toggleLabel="new password"
              />
              {newPassword ? (
                <span className="pw-match-hint">
                  Strength: {strength >= 5 ? "Strong" : strength >= 4 ? "Good" : "Weak"} ({strength}/5)
                </span>
              ) : null}
            </div>
            <div className="field">
              <label htmlFor="acct-confirm-pw">Confirm New Password</label>
              <PasswordField
                id="acct-confirm-pw"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                visible={showConfirm}
                onToggleVisible={() => setShowConfirm((v) => !v)}
                autoComplete="new-password"
                minLength={12}
                placeholder="Re-enter new password"
                ariaInvalid={mismatch}
                toggleLabel="confirm new password"
              />
              {confirmPassword ? (
                <span className={`pw-match-hint ${mismatch ? "pw-match-err" : "pw-match-ok"}`}>
                  {mismatch ? "Passwords do not match" : "Passwords match"}
                </span>
              ) : null}
            </div>
          </div>
          <div className="modal-actions">
            <span className="fine-print left">Minimum 12 characters with upper, lower, digit, and symbol.</span>
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy || mismatch}>
              {busy ? "Updating…" : hasPassword ? "Update Password" : "Save Password"}
            </button>
          </div>
        </form>
      ) : null}
    </div>
  );
}

function BusinessMembersManager({ subscription, onUpdated }) {
  const [members, setMembers] = useState([]);
  const [maxUsers, setMaxUsers] = useState(subscription.max_member_users || 9);
  const [loading, setLoading] = useState(false);
  const [memberEmail, setMemberEmail] = useState("");
  const [memberName, setMemberName] = useState("");
  const [busy, setBusy] = useState(false);
  const [removingId, setRemovingId] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const subId = subscription.subscription_id;
  const active = subscription.status === "active" || subscription.status === "trialing";
  const isFull = members.length >= maxUsers;

  const loadMembers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest(
        `/api/v1/public/subscriptions/${encodeURIComponent(subId)}/members`
      );
      if (!res.ok || !res.data) {
        setErr(res.data?.detail || `Unable to load team users (HTTP ${res.status})`);
        return;
      }
      setMembers(Array.isArray(res.data.members) ? res.data.members : []);
      if (Number.isInteger(res.data.max_member_users)) {
        setMaxUsers(res.data.max_member_users);
      }
    } catch (e) {
      setErr(`Unable to load team users: ${e.message || e}`);
    } finally {
      setLoading(false);
    }
  }, [subId]);

  useEffect(() => {
    loadMembers();
  }, [loadMembers]);

  const handleAdd = async (e) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    setBusy(true);
    try {
      const res = await apiRequest(
        `/api/v1/public/subscriptions/${encodeURIComponent(subId)}/members`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: memberEmail.trim(),
            display_name: memberName.trim() || null,
          }),
        }
      );
      if (!res.ok || !res.data) {
        setErr(res.data?.detail || `Could not add user (HTTP ${res.status})`);
        return;
      }
      setMemberEmail("");
      setMemberName("");
      setMsg(
        `Added ${res.data.member.email} (${res.data.members_count + 1}/${res.data.max_member_users + 1} total users incl. admin).`
      );
      await loadMembers();
      if (onUpdated) await onUpdated();
    } catch (e2) {
      setErr(`Could not add user: ${e2.message || e2}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (memberId, email) => {
    setErr("");
    setMsg("");
    setRemovingId(memberId);
    try {
      const res = await apiRequest(
        `/api/v1/public/subscriptions/${encodeURIComponent(subId)}/members/${encodeURIComponent(memberId)}`,
        { method: "DELETE" }
      );
      if (!res.ok) {
        setErr(res.data?.detail || `Could not remove user (HTTP ${res.status})`);
        return;
      }
      setMsg(`Removed ${email} — download access revoked immediately.`);
      await loadMembers();
      if (onUpdated) await onUpdated();
    } catch (e) {
      setErr(`Could not remove user: ${e.message || e}`);
    } finally {
      setRemovingId("");
    }
  };

  return (
    <div className="members-panel">
      <div className="members-head">
        <div>
          <span className="section-kicker">Business Admin · Team Access</span>
          <p className="muted">
            Up to {maxUsers + 1} total users including you as Admin (add up to {maxUsers} team
            members). Added users inherit macOS &amp; Windows downloads when signed in with their
            matching email.
          </p>
        </div>
        <span className={`status-badge mono ${isFull ? "status-trialing" : "status-active"}`}>
          {members.length + 1} / {maxUsers + 1} users
        </span>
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

      {active ? (
        <form className="members-form" onSubmit={handleAdd}>
          <input
            type="email"
            required
            maxLength={160}
            aria-label="Team user email"
            placeholder="teammate@company.com"
            value={memberEmail}
            disabled={busy || isFull}
            onChange={(e) => setMemberEmail(e.target.value)}
          />
          <input
            type="text"
            maxLength={80}
            aria-label="Team user name (optional)"
            placeholder="Name (optional)"
            value={memberName}
            disabled={busy || isFull}
            onChange={(e) => setMemberName(e.target.value)}
          />
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={busy || isFull}
          >
            {busy ? "Adding…" : isFull ? "Limit Reached" : "Add User"}
          </button>
        </form>
      ) : (
        <p className="fine-print left">
          Reactivate this Business subscription to add or manage team users.
        </p>
      )}

      {loading && !members.length ? (
        <p className="muted">Loading team users…</p>
      ) : members.length ? (
        <ul className="members-list" aria-label="Added Business users">
          {members.map((m) => (
            <li key={m.member_id} className="member-row">
              <div>
                <strong>{m.display_name || m.email}</strong>
                {m.display_name ? <span className="muted"> · {m.email}</span> : null}
              </div>
              <button
                type="button"
                className="btn-chip"
                disabled={removingId === m.member_id}
                onClick={() => handleRemove(m.member_id, m.email)}
              >
                {removingId === m.member_id ? "Removing…" : "Remove"}
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="fine-print left">No users added yet ({maxUsers} slots available).</p>
      )}
    </div>
  );
}

export default function AccountDownloadsPanel({
  open = false,
  user,
  entitlement,
  device,
  onRefresh,
  onChoosePlan,
  onClose,
}) {
  const [downloading, setDownloading] = useState("");
  const [cancelingId, setCancelingId] = useState("");
  const [confirmCancelId, setConfirmCancelId] = useState("");
  const [dlError, setDlError] = useState("");
  const [dlSha, setDlSha] = useState("");

  useEffect(() => {
    if (!open) return undefined;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e) => {
      if (e.key === "Escape" && onClose) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  const handleCancel = async (subId) => {
    setDlError("");
    setDlSha("");
    setCancelingId(subId);
    try {
      const res = await apiRequest(
        `/api/v1/public/subscriptions/${encodeURIComponent(subId)}/cancel`,
        { method: "POST" }
      );
      if (!res.ok) {
        setDlError(res.data?.detail || `Cancel failed (HTTP ${res.status})`);
        return;
      }
      setConfirmCancelId("");
      setDlSha(
        res.data?.message ||
          (res.data?.status === "canceled"
            ? "Subscription canceled — no automatic charge will occur."
            : "Subscription canceled. Charged billing periods are non-refundable; access continues until the end of the current paid period.")
      );
      await onRefresh();
    } catch (err) {
      setDlError(`Cancel failed: ${err.message || err}`);
    } finally {
      setCancelingId("");
    }
  };

  if (!user || !open) return null;

  const subs = entitlement?.subscriptions || [];
  const allowed = new Set(entitlement?.allowed_platforms || []);
  const hasActive = Boolean(entitlement?.has_active_subscription);
  const primaryOs = device?.os === "windows" ? "windows" : "macos";
  const otherOs = primaryOs === "windows" ? "macos" : "windows";

  const triggerDownload = async (osId) => {
    setDlError("");
    setDlSha("");
    setDownloading(osId);
    try {
      const resp = await fetch(`/api/v1/public/downloads/${encodeURIComponent(osId)}`, {
        credentials: "same-origin",
      });
      if (!resp.ok) {
        let msg = `HTTP ${resp.status}`;
        try {
          const j = await resp.json();
          msg = j.detail || msg;
        } catch {
          // keep HTTP status
        }
        setDlError(msg);
        return;
      }
      const sha = resp.headers.get("X-Content-SHA256") || "";
      const disp = resp.headers.get("Content-Disposition") || "";
      const match = /filename="([^"]+)"/.exec(disp);
      const fname = match ? match[1] : `codeclap-${osId}-bootstrap.zip`;
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setDlSha(`${fname} • SHA-256: ${sha.slice(0, 16)}…`);
    } catch (err) {
      setDlError(`Download failed: ${err.message || err}`);
    } finally {
      setDownloading("");
    }
  };

  return (
    <div
      id="account"
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="account-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && onClose) onClose();
      }}
    >
      <div className="modal-panel account-drawer-panel">
        <div className="modal-header">
          <div>
            <span className="section-kicker">My Account &amp; Software Downloads</span>
            <h2 id="account-drawer-title">Welcome, {user.display_name}</h2>
            <p className="muted">
              {[user.email, user.phone_masked].filter(Boolean).join(" • ")} —{" "}
              {device.hint}
            </p>
            {Array.isArray(user.auth_providers) && user.auth_providers.length > 0 ? (
              <div className="auth-methods-row" aria-label="Linked sign-in methods">
                {user.auth_providers.map((m) => (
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
            ) : null}
          </div>
          <button
            type="button"
            className="btn-chip account-drawer-close"
            aria-label="Close account panel"
            onClick={onClose}
          >
            Close
          </button>
        </div>

        <div className="account-drawer-body">
          <div className="header-cta account-drawer-actions">
            <button type="button" className="btn btn-outline btn-sm" onClick={onRefresh}>
              Refresh Status
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                if (onClose) onClose();
                if (onChoosePlan) onChoosePlan();
              }}
            >
              New Subscription
            </button>
          </div>

          {dlError ? (
            <div className="inline-alert inline-danger" role="alert">
              {dlError}
            </div>
          ) : null}
          {dlSha ? (
            <div className="inline-alert inline-ok" role="status">
              Download started: {dlSha}
            </div>
          ) : null}

          {entitlement?.notification_message ? (
            <div
              className={`inline-alert ${
                entitlement.notification_severity === "error"
                  ? "inline-danger"
                  : "inline-warn"
              }`}
              role="alert"
            >
              <div className="members-head">
                <span>{entitlement.notification_message}</span>
                {!hasActive ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      if (onClose) onClose();
                      if (onChoosePlan) onChoosePlan();
                    }}
                  >
                    {entitlement.subscription_ended ? "Subscribe Again" : "View Plans"}
                  </button>
                ) : null}
              </div>
            </div>
          ) : null}

          {hasActive ? (
            <div className="download-hero">
              <div>
                <span className="badge-glow">Subscription Active • Ready to Download</span>
                <h4>
                  Recommended for your device:{" "}
                  {primaryOs === "windows" ? "Windows (x64 / ARM64)" : "macOS (Apple Silicon & Intel)"}
                </h4>
                <p className="muted">
                  SHA-256 verified bootstrap launcher package (.zip) with live sign-in &amp;
                  subscription verification built in. Notarized `.dmg` / EV-signed `.msi` installers
                  require org code-signing certificates in CI.
                </p>
              </div>
              <div className="download-btns">
                {allowed.has(primaryOs) ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-lg"
                    disabled={Boolean(downloading)}
                    onClick={() => triggerDownload(primaryOs)}
                  >
                    {downloading === primaryOs
                      ? "Preparing…"
                      : `Download for ${primaryOs === "windows" ? "Windows" : "macOS"}`}
                  </button>
                ) : null}
                {allowed.has(otherOs) ? (
                  <button
                    type="button"
                    className="btn btn-outline"
                    disabled={Boolean(downloading)}
                    onClick={() => triggerDownload(otherOs)}
                  >
                    {downloading === otherOs
                      ? "Preparing…"
                      : `Also download for ${otherOs === "windows" ? "Windows" : "macOS"}`}
                  </button>
                ) : null}
              </div>
            </div>
          ) : !entitlement?.notification_message ? (
            <div className="inline-alert inline-warn">
              No active subscription yet. Choose Individual or Business below — both include a
              7-day free trial and unlock macOS &amp; Windows downloads immediately.
            </div>
          ) : null}

          <AccountContactCard user={user} onUpdated={onRefresh} />

          <ChangePasswordCard user={user} onChanged={onRefresh} />

          {subs.length ? (
            <div className="sub-list">
              {subs.map((s) => {
                const isMember = s.access_role === "member";
                const isBusinessAdmin = s.plan_tier === "business" && s.access_role === "admin";
                const planLabel = s.plan_tier === "business" ? "Business" : "Individual";
                const titleLabel =
                  s.plan_tier === "business" ? `${s.org_name} (${planLabel})` : "Individual Plan";
                const periodEndStr = s.current_period_end
                  ? String(s.current_period_end).slice(0, 10)
                  : "";
                const canCancel =
                  !isMember &&
                  (s.status === "pending_payment" ||
                    s.status === "trialing" ||
                    s.status === "past_due" ||
                    (s.status === "active" && s.auto_renew && !s.cancel_at_period_end));
                return (
                  <div key={s.subscription_id} className="sub-block">
                    <div className="sub-row">
                      <div>
                        <strong>{titleLabel}</strong>
                        <div className="muted sub-meta-row">
                          {isMember ? (
                            <span>Team Member access · Managed by {s.org_name}</span>
                          ) : (
                            <>
                              <span>
                                {s.subscription_id} • {s.billing_cycle} • {s.country_code} /{" "}
                                {s.currency}
                              </span>
                              {s.card_brand ? (
                                <span className="sub-card-inline">
                                  <CardBrandLogo id={s.card_brand} size="sm" />
                                  {s.card_last4 ? <span>•••• {s.card_last4}</span> : null}
                                </span>
                              ) : null}
                              {s.status === "pending_payment" ? (
                                <span>
                                  • Awaiting payment gateway confirmation (locked until confirmed)
                                </span>
                              ) : null}
                              {s.payment_confirmed && s.payment_confirmed_at ? (
                                <span>
                                  • Payment confirmed {String(s.payment_confirmed_at).slice(0, 10)}
                                </span>
                              ) : null}
                              {s.status === "trialing" && s.trial_ends_at ? (
                                <span>
                                  • Cancel before day 7 ({String(s.trial_ends_at).slice(0, 10)})
                                </span>
                              ) : null}
                              {s.status === "active" && s.cancel_at_period_end && periodEndStr ? (
                                <span>• Canceled (no refund) · Access until {periodEndStr}</span>
                              ) : null}
                              {s.status === "expired" && periodEndStr ? (
                                <span>• Ended on {periodEndStr}</span>
                              ) : null}
                              {s.status === "past_due" && s.payment_attempts > 0 ? (
                                <span>
                                  • Payment retry {s.payment_attempts}/{s.max_payment_attempts || 3}
                                </span>
                              ) : null}
                              {s.cancellation_reason === "payment_failed_after_3_attempts" ? (
                                <span>• Canceled after 3 failed payment attempts</span>
                              ) : null}
                            </>
                          )}
                        </div>
                      </div>
                      <div className="sub-row-right">
                        {isMember ? (
                          <span className="badge-glow">Member Seat</span>
                        ) : null}
                        <span className={`status-badge status-${s.status}`}>
                          {s.status === "pending_payment"
                            ? "awaiting payment"
                            : s.status === "trialing"
                              ? "7-day trial"
                              : s.status === "active" && s.cancel_at_period_end
                                ? "ending"
                                : s.status}
                        </span>
                        {!isMember ? (
                          <strong>
                            {fmtMoney(s.total_with_tax_minor, s.currency, s.minor_unit_exponent)}
                          </strong>
                        ) : null}
                        {canCancel ? (
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            disabled={cancelingId === s.subscription_id}
                            onClick={() => setConfirmCancelId(s.subscription_id)}
                          >
                            {s.status === "pending_payment"
                              ? "Cancel Checkout"
                              : s.status === "trialing"
                                ? "Cancel Trial"
                                : "Cancel Subscription"}
                          </button>
                        ) : null}
                      </div>
                    </div>
                    {confirmCancelId === s.subscription_id ? (
                      <div className="inline-alert inline-warn" role="alertdialog" aria-label="Confirm cancellation">
                        <div className="members-head">
                          <span>
                            {s.status === "pending_payment"
                              ? "Cancel this pending checkout? No payment has been confirmed."
                              : s.status === "trialing"
                                ? "Cancel your 7-day free trial now? No automatic charge will occur."
                                : `Cancel your ${planLabel} subscription? Payments for charged billing periods are non-refundable (except where required by applicable law). You will keep full access until ${periodEndStr || "the end of the current paid period"}.`}
                          </span>
                          <div className="header-cta">
                            <button
                              type="button"
                              className="btn btn-outline btn-sm"
                              onClick={() => setConfirmCancelId("")}
                            >
                              Keep Plan
                            </button>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={cancelingId === s.subscription_id}
                              onClick={() => handleCancel(s.subscription_id)}
                            >
                              {cancelingId === s.subscription_id
                                ? "Canceling…"
                                : "Confirm Cancel"}
                            </button>
                          </div>
                        </div>
                      </div>
                    ) : null}
                    {isBusinessAdmin ? (
                      <BusinessMembersManager subscription={s} onUpdated={onRefresh} />
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
