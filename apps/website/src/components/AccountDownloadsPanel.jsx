import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../shared/api.js";
import { fmtMoney } from "../shared/format.js";
import { CardBrandLogo } from "./CardBrandLogo.jsx";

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
  user,
  entitlement,
  device,
  onRefresh,
  onChoosePlan,
}) {
  const [downloading, setDownloading] = useState("");
  const [cancelingId, setCancelingId] = useState("");
  const [dlError, setDlError] = useState("");
  const [dlSha, setDlSha] = useState("");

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
      setDlSha(
        res.data?.status === "canceled"
          ? "Trial canceled — no automatic charge will occur."
          : "Auto-renewal canceled at the end of the current period."
      );
      await onRefresh();
    } catch (err) {
      setDlError(`Cancel failed: ${err.message || err}`);
    } finally {
      setCancelingId("");
    }
  };

  if (!user) return null;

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
    <section id="account" className="section">
      <div className="container">
        <div className="account-card reveal is-visible">
          <div className="account-head">
            <div>
              <span className="section-kicker">My Account &amp; Software Downloads</span>
              <h3>Welcome, {user.display_name}</h3>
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
            <div className="header-cta">
              <button type="button" className="btn btn-outline btn-sm" onClick={onRefresh}>
                Refresh Status
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={onChoosePlan}
              >
                New Subscription
              </button>
            </div>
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

          {hasActive ? (
            <div className="download-hero">
              <div>
                <span className="badge-glow">Subscription Active • Ready to Download</span>
                <h4>
                  Recommended for your device:{" "}
                  {primaryOs === "windows" ? "Windows (x64 / ARM64)" : "macOS (Apple Silicon & Intel)"}
                </h4>
                <p className="muted">
                  SHA-256 verified bootstrap launcher package (.zip). Notarized `.dmg` / EV-signed
                  `.msi` installers require org code-signing certificates in CI.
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
          ) : (
            <div className="inline-alert inline-warn">
              No active subscription yet. Choose Individual or Business below — both include a
              7-day free trial and unlock macOS &amp; Windows downloads immediately.
            </div>
          )}

          {subs.length ? (
            <div className="sub-list">
              {subs.map((s) => {
                const isMember = s.access_role === "member";
                const isBusinessAdmin = s.plan_tier === "business" && s.access_role === "admin";
                const planLabel = s.plan_tier === "business" ? "Business" : "Individual";
                return (
                  <div key={s.subscription_id} className="sub-block">
                    <div className="sub-row">
                      <div>
                        <strong>
                          {s.org_name} ({planLabel})
                        </strong>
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
                              {s.status === "trialing" && s.trial_ends_at ? (
                                <span>
                                  • Cancel before day 7 ({String(s.trial_ends_at).slice(0, 10)})
                                </span>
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
                          {s.status === "trialing" ? "7-day trial" : s.status}
                        </span>
                        {!isMember ? (
                          <strong>
                            {fmtMoney(s.total_with_tax_minor, s.currency, s.minor_unit_exponent)}
                          </strong>
                        ) : null}
                        {!isMember &&
                        (s.status === "trialing" ||
                          s.status === "past_due" ||
                          (s.status === "active" && s.auto_renew)) &&
                        !s.cancel_at_period_end ? (
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            disabled={cancelingId === s.subscription_id}
                            onClick={() => handleCancel(s.subscription_id)}
                          >
                            {cancelingId === s.subscription_id
                              ? "Canceling…"
                              : s.status === "trialing"
                                ? "Cancel Trial"
                                : "Cancel Renewal"}
                          </button>
                        ) : null}
                      </div>
                    </div>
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
    </section>
  );
}
