import { useState } from "react";
import { apiRequest } from "../shared/api.js";
import { fmtMoney } from "../shared/format.js";
import { CardBrandLogo } from "./CardBrandLogo.jsx";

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
          ? "Trial canceled — no charge will occur after day 7."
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
              No active subscription yet. Choose a plan below — paid invoice requests unlock
              downloads automatically as soon as payment is confirmed.
            </div>
          )}

          {subs.length ? (
            <div className="sub-list">
              {subs.map((s) => (
                <div key={s.subscription_id} className="sub-row">
                  <div>
                    <strong>
                      {s.org_name} ({s.plan_tier})
                    </strong>
                    <div className="muted sub-meta-row">
                      <span>
                        {s.subscription_id} • {s.billing_cycle} • {s.country_code} / {s.currency}
                      </span>
                      {s.card_brand ? (
                        <span className="sub-card-inline">
                          <CardBrandLogo id={s.card_brand} size="sm" />
                          {s.card_last4 ? <span>•••• {s.card_last4}</span> : null}
                        </span>
                      ) : null}
                      {s.status === "trialing" && s.trial_ends_at ? (
                        <span>• Trial ends {String(s.trial_ends_at).slice(0, 10)}</span>
                      ) : null}
                    </div>
                  </div>
                  <div className="sub-row-right">
                    <span className={`status-badge status-${s.status}`}>
                      {s.status === "trialing" ? "7-day trial" : s.status}
                    </span>
                    <strong>
                      {fmtMoney(s.total_with_tax_minor, s.currency, s.minor_unit_exponent)}
                    </strong>
                    {(s.status === "trialing" || (s.status === "active" && s.auto_renew)) &&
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
              ))}
            </div>
          ) : null}
        </div>
      </div>
    </section>
  );
}
