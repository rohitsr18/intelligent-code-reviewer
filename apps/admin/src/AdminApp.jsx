import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest, setCsrfToken } from "./shared/api.js";
import AlertsPanel from "./components/AlertsPanel.jsx";
import AuditPanel from "./components/AuditPanel.jsx";
import AuthGate from "./components/AuthGate.jsx";
import BillingSummaryPanel from "./components/BillingSummaryPanel.jsx";
import ChangePasswordGate from "./components/ChangePasswordGate.jsx";
import { CodeClapMark, CodeClapWordmark } from "./components/CodeClapLogo.jsx";
import PaymentsPanel from "./components/PaymentsPanel.jsx";
import PerformancePanel from "./components/PerformancePanel.jsx";
import SubscriptionsPanel from "./components/SubscriptionsPanel.jsx";
import UsersPanel from "./components/UsersPanel.jsx";

export default function AdminApp() {
  const [authReady, setAuthReady] = useState(false);
  const [currentUser, setCurrentUser] = useState(null);
  const [changingPassword, setChangingPassword] = useState(false);
  const [pwMaxAgeDays, setPwMaxAgeDays] = useState(45);
  const [bootstrapInfo, setBootstrapInfo] = useState(null);
  const [roles, setRoles] = useState([]);
  const [activeNav, setActiveNav] = useState("overview");
  const [windowSeconds, setWindowSeconds] = useState("300");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [overview, setOverview] = useState(null);
  const [taxProfiles, setTaxProfiles] = useState([]);
  const [sellerCountry, setSellerCountry] = useState("US");
  const [taxDisclaimer, setTaxDisclaimer] = useState("");
  const [subscriptions, setSubscriptions] = useState([]);
  const [payments, setPayments] = useState([]);
  const [errorMsg, setErrorMsg] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const profilesLoadedRef = useRef(false);

  const checkSession = useCallback(async () => {
    try {
      const meRes = await apiRequest("/api/v1/admin/auth/me");
      if (meRes.ok && meRes.data?.user) {
        setCsrfToken(meRes.data.csrf_token || "");
        setCurrentUser(meRes.data.user);
        if (meRes.data.password_max_age_days) setPwMaxAgeDays(meRes.data.password_max_age_days);
        setRoles(meRes.data.roles || []);
        setAuthReady(true);
        return;
      }
    } catch {
      // fall through
    }
    try {
      const bsRes = await apiRequest("/api/v1/admin/auth/bootstrap-status");
      if (bsRes.ok && bsRes.data) {
        setBootstrapInfo(bsRes.data);
        setRoles(bsRes.data.roles || []);
      }
    } catch {
      // ignore
    }
    setCurrentUser(null);
    setAuthReady(true);
  }, []);

  useEffect(() => {
    checkSession();
  }, [checkSession]);

  const loadAll = useCallback(async () => {
    if (!currentUser || currentUser.password_change_required) return;
    setErrorMsg("");
    try {
      const ovRes = await apiRequest(
        `/api/v1/admin/overview?window_seconds=${encodeURIComponent(windowSeconds)}`
      );
      if (ovRes.status === 401 || ovRes.status === 403) {
        setCurrentUser(null);
        setOverview(null);
        setCsrfToken("");
        return;
      }
      if (!ovRes.ok || !ovRes.data) throw new Error(`HTTP ${ovRes.status}`);
      setOverview(ovRes.data);

      const perms = new Set(ovRes.data.permissions || currentUser.permissions || []);
      const canBilling = perms.has("billing_view") || perms.has("billing_manage");

      const [subsRes, payRes, profRes] = await Promise.all([
        canBilling ? apiRequest("/api/v1/admin/subscriptions") : Promise.resolve(null),
        canBilling ? apiRequest("/api/v1/admin/payments?limit=50") : Promise.resolve(null),
        profilesLoadedRef.current ? Promise.resolve(null) : apiRequest("/api/v1/admin/tax-profiles"),
      ]);
      if (subsRes && subsRes.ok && Array.isArray(subsRes.data)) setSubscriptions(subsRes.data);
      if (payRes && payRes.ok && Array.isArray(payRes.data)) setPayments(payRes.data);
      if (profRes && profRes.ok && profRes.data) {
        profilesLoadedRef.current = true;
        setTaxProfiles(profRes.data.profiles || []);
        setSellerCountry(profRes.data.seller_country || "US");
        setTaxDisclaimer(profRes.data.disclaimer || "");
      }
    } catch (err) {
      setErrorMsg(`Failed to refresh admin console: ${err.message || err}`);
    }
  }, [currentUser, windowSeconds]);

  useEffect(() => {
    if (currentUser) loadAll();
  }, [currentUser, loadAll]);

  useEffect(() => {
    if (!currentUser || !autoRefresh) return undefined;
    const id = setInterval(loadAll, 15000);
    return () => clearInterval(id);
  }, [currentUser, autoRefresh, loadAll]);

  const handleAlertAction = async (alertId, action) => {
    setErrorMsg("");
    try {
      const res = await apiRequest(
        `/api/v1/admin/alerts/${encodeURIComponent(alertId)}/${action}`,
        { method: "POST" }
      );
      if (!res.ok) throw new Error(res.data?.detail || `HTTP ${res.status}`);
      setStatusMsg(`Alert ${alertId} ${action}d.`);
      await loadAll();
    } catch (err) {
      setErrorMsg(`Alert update failed: ${err.message || err}`);
    }
  };

  const handleSignOut = async () => {
    await apiRequest("/api/v1/admin/auth/logout", { method: "POST" }).catch(() => {});
    setCsrfToken("");
    setCurrentUser(null);
    setChangingPassword(false);
    setOverview(null);
    setActiveNav("overview");
    setStatusMsg("Signed out safely.");
    setErrorMsg("");
  };

  const perms = new Set(overview?.permissions || currentUser?.permissions || []);
  const alertCount = (overview?.active_alerts || []).length;

  const navItems = [
    { id: "overview", label: "Overview", show: true },
    { id: "alerts", label: "24×7 Alerts", badge: alertCount, show: true },
    { id: "performance", label: "Performance SLA", show: perms.has("performance_manage") || perms.has("overview") },
    { id: "billing", label: "Revenue & Tax", show: perms.has("billing_manage") || perms.has("website_manage") || perms.has("overview") },
    { id: "subscriptions", label: "Subscriptions", show: perms.has("billing_manage") || perms.has("website_manage") },
    { id: "payments", label: "Payments Ledger", show: perms.has("billing_manage") || perms.has("website_manage") },
    { id: "users", label: "Team Access", show: perms.has("users_manage") },
    { id: "audit", label: "Audit Log", show: perms.has("audit_view") },
  ].filter((item) => item.show);

  if (!authReady) {
    return (
      <div className="auth-shell-bg">
        <div className="panel auth-loading">Initializing secure admin session…</div>
      </div>
    );
  }

  if (!currentUser) {
    return (
      <div className="auth-shell-bg">
        <div className="auth-split">
          <aside className="auth-brand-pane">
            <div className="brand">
              <CodeClapMark className="brand-svg" />
              <div>
                <h1 className="brand-title">
                  <CodeClapWordmark className="brand-wordmark" />
                </h1>
                <p className="brand-subtitle">Command Center</p>
              </div>
            </div>
            <h2 className="auth-hero-heading">Operations, Billing &amp; 24×7 Reliability.</h2>
            <p className="auth-hero-copy">
              Manage customer subscriptions, country-specific GST/VAT/Sales Tax billing, live SLA
              latency alerts, and multi-role staff access from one hardened console.
            </p>
            <div className="auth-feature-pills">
              <span>PBKDF2-SHA256 Auth</span>
              <span>Email / Phone OTP Reset</span>
              <span>CSRF Strict Cookies</span>
              <span>4-Tier RBAC</span>
            </div>
          </aside>
          <AuthGate
            bootstrapInfo={bootstrapInfo}
            onSignedIn={(user, nextRoles) => {
              setCurrentUser(user);
              if (nextRoles.length) setRoles(nextRoles);
              setErrorMsg("");
              setStatusMsg(`Welcome, ${user.display_name || user.email}.`);
            }}
          />
        </div>
      </div>
    );
  }

  if (currentUser.password_change_required || changingPassword) {
    return (
      <ChangePasswordGate
        user={currentUser}
        forced={Boolean(currentUser.password_change_required)}
        maxAgeDays={pwMaxAgeDays}
        onChanged={(updatedUser) => {
          setCurrentUser(updatedUser);
          setChangingPassword(false);
          setErrorMsg("");
          setStatusMsg(
            `Password updated. Next rotation due in ${updatedUser.password_days_remaining} days.`
          );
        }}
        onCancel={() => setChangingPassword(false)}
        onSignOut={handleSignOut}
      />
    );
  }

  return (
    <div className="cmd-shell">
      <aside className="cmd-sidebar" aria-label="Admin sections">
        <div className="sidebar-brand">
          <CodeClapMark className="brand-svg" />
          <div>
            <div className="sidebar-title">
              <CodeClapWordmark className="brand-wordmark" />
            </div>
            <span className="badge badge-version">{currentUser.access_role}</span>
          </div>
        </div>
        <nav className="sidebar-nav">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item${activeNav === item.id ? " is-active" : ""}`}
              onClick={() => setActiveNav(item.id)}
            >
              <span>{item.label}</span>
              {item.badge ? <span className="nav-badge">{item.badge}</span> : null}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="sidebar-user">
            <strong>{currentUser.display_name || currentUser.email}</strong>
            <span className="hint-text">{currentUser.email}</span>
            {currentUser.auth_source !== "iap_admin" ? (
              <span
                className={`badge ${
                  currentUser.password_days_remaining <= 7 ? "badge-warn" : "badge-version"
                }`}
              >
                Password expires in {currentUser.password_days_remaining}d
              </span>
            ) : null}
          </div>
          {currentUser.auth_source !== "iap_admin" ? (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setChangingPassword(true)}
            >
              Change Password
            </button>
          ) : null}
          <button type="button" className="btn btn-sm btn-danger" onClick={handleSignOut}>
            Sign Out
          </button>
        </div>
      </aside>

      <div className="cmd-main">
        <header className="cmd-topbar">
          <div>
            <h1 className="topbar-title">
              {(navItems.find((n) => n.id === activeNav) || navItems[0]).label}
            </h1>
            <p className="hint-text">24×7 Performance, Multi-Currency Billing &amp; RBAC Governance</p>
          </div>
          <div className="header-status-group">
            <label className="badge" htmlFor="auto-refresh-toggle">
              <input
                id="auto-refresh-toggle"
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Live (15s)
            </label>
            <button type="button" className="btn btn-sm" onClick={loadAll}>
              Refresh
            </button>
          </div>
        </header>

        <main className="cmd-content">
          {errorMsg ? (
            <div className="alert alert-danger" role="alert">
              {errorMsg}
            </div>
          ) : null}
          {statusMsg ? (
            <div className="alert alert-ok" role="status">
              {statusMsg}
            </div>
          ) : null}

          {overview ? (
            <div className="admin-stack">
              {activeNav === "overview" || activeNav === "alerts" ? (
                <AlertsPanel
                  alerts={overview.active_alerts || []}
                  onAction={handleAlertAction}
                  canManage={perms.has("alerts_manage")}
                />
              ) : null}
              {(activeNav === "overview" || activeNav === "performance") &&
              (perms.has("performance_manage") || perms.has("overview")) ? (
                <PerformancePanel
                  performance={overview.performance || {}}
                  windowSeconds={windowSeconds}
                  onWindowChange={setWindowSeconds}
                />
              ) : null}
              {(activeNav === "overview" || activeNav === "billing") &&
              (perms.has("billing_manage") || perms.has("website_manage") || perms.has("overview")) ? (
                <BillingSummaryPanel
                  billing={overview.billing || {}}
                  paymentsEnabled={Boolean(overview.config?.payments_enabled)}
                  disclaimer={taxDisclaimer}
                />
              ) : null}
              {activeNav === "subscriptions" &&
              (perms.has("billing_manage") || perms.has("website_manage")) ? (
                <SubscriptionsPanel
                  subscriptions={subscriptions}
                  profiles={taxProfiles}
                  sellerCountry={sellerCountry}
                  onMutated={loadAll}
                  onError={setErrorMsg}
                  onStatus={setStatusMsg}
                />
              ) : null}
              {activeNav === "payments" &&
              (perms.has("billing_manage") || perms.has("website_manage")) ? (
                <PaymentsPanel
                  payments={payments}
                  profiles={taxProfiles}
                  sellerCountry={sellerCountry}
                  onMutated={loadAll}
                  onError={setErrorMsg}
                  onStatus={setStatusMsg}
                />
              ) : null}
              {activeNav === "users" && perms.has("users_manage") ? (
                <UsersPanel roles={roles} onError={setErrorMsg} onStatus={setStatusMsg} />
              ) : null}
              {activeNav === "audit" && perms.has("audit_view") ? (
                <AuditPanel logs={overview.recent_audit || []} />
              ) : null}
            </div>
          ) : null}
        </main>
      </div>
    </div>
  );
}
