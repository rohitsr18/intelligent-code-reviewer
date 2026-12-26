import { useEffect, useRef, useState } from "react";
import { apiRequest } from "../shared/api.js";
import { fmtMoney } from "../shared/format.js";
import { CardBrandLogo } from "./CardBrandLogo.jsx";
import AccountContactCard from "./account/AccountContactCard.jsx";
import BusinessMembersManager from "./account/BusinessMembersManager.jsx";
import ChangePasswordCard from "./account/ChangePasswordCard.jsx";

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "profile", label: "Profile" },
  { id: "security", label: "Security" },
];

function getInitials(name) {
  const parts = String(name || "U").trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "U";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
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
  const [activeTab, setActiveTab] = useState("overview");
  const [downloading, setDownloading] = useState("");
  const [cancelingId, setCancelingId] = useState("");
  const [confirmCancelId, setConfirmCancelId] = useState("");
  const [dlError, setDlError] = useState("");
  const [dlSha, setDlSha] = useState("");
  const tabRefs = useRef([]);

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
      setConfirmCancelId("");
      setDlError("");
      setDlSha("");
    };
  }, [open, onClose]);

  if (!user || !open) return null;

  const subs = entitlement?.subscriptions || [];
  const allowed = new Set(entitlement?.allowed_platforms || []);
  const hasActive = Boolean(entitlement?.has_active_subscription);
  const primaryOs = device?.os === "windows" ? "windows" : "macos";
  const otherOs = primaryOs === "windows" ? "macos" : "windows";
  const contactSummary = [user.email, user.phone_masked].filter(Boolean).join(" • ");

  const handleTabKeyDown = (e, idx) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const nextIdx =
      e.key === "ArrowRight" ? (idx + 1) % TABS.length : (idx - 1 + TABS.length) % TABS.length;
    setActiveTab(TABS[nextIdx].id);
    tabRefs.current[nextIdx]?.focus();
  };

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
          <div className="acct-profile-head">
            <span className="acct-avatar-lg" aria-hidden="true">
              {getInitials(user.display_name)}
            </span>
            <div className="acct-profile-copy">
              <span className="section-kicker">My Account</span>
              <h2 id="account-drawer-title">{user.display_name}</h2>
              {contactSummary ? <p className="muted">{contactSummary}</p> : null}
            </div>
          </div>
          <button
            type="button"
            className="btn-chip account-drawer-close"
            aria-label="Close My Account"
            onClick={onClose}
          >
            Close
          </button>
        </div>

        <div className="acct-tabs" role="tablist" aria-label="My Account sections">
          {TABS.map((tab, idx) => (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              id={`acct-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              aria-controls={`acct-panel-${tab.id}`}
              tabIndex={activeTab === tab.id ? 0 : -1}
              className={`acct-tab${activeTab === tab.id ? " is-active" : ""}`}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="account-drawer-body">
          {activeTab === "overview" ? (
            <div
              id="acct-panel-overview"
              role="tabpanel"
              aria-labelledby="acct-tab-overview"
              className="acct-tabpanel"
            >
              <div className="acct-btn-row account-drawer-actions">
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
                  {dlSha}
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
                    <span className="badge-glow">Payment Confirmed · Ready to Download</span>
                    <h4>
                      Recommended:{" "}
                      {primaryOs === "windows"
                        ? "Windows (x64 / ARM64)"
                        : "macOS (Apple Silicon & Intel)"}
                    </h4>
                    <p className="muted">
                      SHA-256 verified launcher package (.zip) with live sign-in and subscription
                      verification built in.
                    </p>
                  </div>
                  <div className="download-btns">
                    {allowed.has(primaryOs) ? (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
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
                        className="btn btn-outline btn-sm"
                        disabled={Boolean(downloading)}
                        onClick={() => triggerDownload(otherOs)}
                      >
                        {downloading === otherOs
                          ? "Preparing…"
                          : `Also for ${otherOs === "windows" ? "Windows" : "macOS"}`}
                      </button>
                    ) : null}
                  </div>
                </div>
              ) : !entitlement?.notification_message ? (
                <div className="inline-alert inline-warn">
                  No active subscription yet. Choose Individual or Business to unlock CodeClap
                  access and macOS/Windows downloads once payment is confirmed.
                </div>
              ) : null}

              {subs.length ? (
                <div className="sub-list">
                  {subs.map((s) => {
                    const isMember = s.access_role === "member";
                    const isBusinessAdmin =
                      s.plan_tier === "business" && s.access_role === "admin";
                    const planLabel = s.plan_tier === "business" ? "Business" : "Individual";
                    const titleLabel =
                      s.plan_tier === "business"
                        ? `${s.org_name} (${planLabel})`
                        : "Individual Plan";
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
                                    <span>• Awaiting payment gateway confirmation</span>
                                  ) : null}
                                  {s.payment_confirmed && s.payment_confirmed_at ? (
                                    <span>
                                      • Confirmed {String(s.payment_confirmed_at).slice(0, 10)}
                                    </span>
                                  ) : null}
                                  {s.status === "active" &&
                                  s.cancel_at_period_end &&
                                  periodEndStr ? (
                                    <span>
                                      • Canceled (no refund) · Access until {periodEndStr}
                                    </span>
                                  ) : null}
                                  {s.status === "expired" && periodEndStr ? (
                                    <span>• Ended on {periodEndStr}</span>
                                  ) : null}
                                  {s.status === "past_due" && s.payment_attempts > 0 ? (
                                    <span>
                                      • Retry {s.payment_attempts}/{s.max_payment_attempts || 3}
                                    </span>
                                  ) : null}
                                </>
                              )}
                            </div>
                          </div>
                          <div className="sub-row-right">
                            {isMember ? <span className="badge-glow">Member Seat</span> : null}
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
                                {fmtMoney(
                                  s.total_with_tax_minor,
                                  s.currency,
                                  s.minor_unit_exponent
                                )}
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
                                    : "Cancel Plan"}
                              </button>
                            ) : null}
                          </div>
                        </div>

                        {confirmCancelId === s.subscription_id ? (
                          <div
                            className="inline-alert inline-warn"
                            role="alertdialog"
                            aria-label="Confirm cancellation"
                          >
                            <div className="members-head">
                              <span>
                                {s.status === "pending_payment"
                                  ? "Cancel this pending checkout? No payment has been confirmed."
                                  : s.status === "trialing"
                                    ? "Cancel your 7-day free trial now? No automatic charge will occur."
                                    : `Cancel your ${planLabel} subscription? Payments for charged billing periods are non-refundable (except where required by applicable law). Access continues until ${periodEndStr || "the end of the current paid period"}.`}
                              </span>
                              <div className="acct-btn-row">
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

              <p className="fine-print left">{device?.hint}</p>
            </div>
          ) : null}

          {activeTab === "profile" ? (
            <div
              id="acct-panel-profile"
              role="tabpanel"
              aria-labelledby="acct-tab-profile"
              className="acct-tabpanel"
            >
              <AccountContactCard user={user} onUpdated={onRefresh} />
            </div>
          ) : null}

          {activeTab === "security" ? (
            <div
              id="acct-panel-security"
              role="tabpanel"
              aria-labelledby="acct-tab-security"
              className="acct-tabpanel"
            >
              <ChangePasswordCard user={user} onChanged={onRefresh} />
              <div className="account-security-box">
                <span className="section-kicker">Session Protection</span>
                <p className="muted">
                  CodeClap uses HttpOnly SameSite=Strict session cookies, CSRF tokens on every
                  change, and automatic session rotation whenever your password is updated.
                </p>
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
