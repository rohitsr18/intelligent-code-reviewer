import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest, setCsrfToken } from "./shared/api.js";
import AlertsPanel from "./components/AlertsPanel.jsx";
import AuditPanel from "./components/AuditPanel.jsx";
import AuthGate from "./components/AuthGate.jsx";
import BillingSummaryPanel from "./components/BillingSummaryPanel.jsx";
import PaymentsPanel from "./components/PaymentsPanel.jsx";
import PerformancePanel from "./components/PerformancePanel.jsx";
import SubscriptionsPanel from "./components/SubscriptionsPanel.jsx";
import UsersPanel from "./components/UsersPanel.jsx";

export default function AdminApp() {
  const [authReady, setAuthReady] = useState(false);
  const [currentUser, setCurrentUser] = useState(null);
  const [bootstrapInfo, setBootstrapInfo] = useState(null);
  const [roles, setRoles] = useState([]);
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
        setRoles(meRes.data.roles || []);
        setAuthReady(true);
        return;
      }
    } catch {
      // fall through to bootstrap status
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
    if (!currentUser) return;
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
      const canBilling = perms.has("billing_manage") || perms.has("overview");

      const [subsRes, payRes, profRes] = await Promise.all([
        canBilling ? apiRequest("/api/v1/admin/subscriptions") : Promise.resolve(null),
        canBilling ? apiRequest("/api/v1/admin/payments?limit=50") : Promise.resolve(null),
        profilesLoadedRef.current
          ? Promise.resolve(null)
          : apiRequest("/api/v1/admin/tax-profiles"),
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
    setOverview(null);
    setStatusMsg("Signed out safely.");
    setErrorMsg("");
  };

  const perms = new Set(overview?.permissions || currentUser?.permissions || []);

  return (
    <>
      <header className="app-header">
        <div className="header-inner">
          <div className="brand">
            <div className="brand-icon" aria-hidden="true">
              CS
            </div>
            <div>
              <div className="brand-title-row">
                <h1 className="brand-title">Admin Operations Console</h1>
                <span className="badge badge-version">RBAC: Admin Only</span>
              </div>
              <p className="brand-subtitle">
                Email / Phone Sign-In • OTP Reset • Multi-Role Access • 24×7 Monitoring
              </p>
            </div>
          </div>
          <div className="header-status-group">
            {currentUser ? (
              <>
                <span className="badge">
                  {currentUser.display_name || currentUser.email} ({currentUser.access_role})
                </span>
                <label className="badge" htmlFor="auto-refresh-toggle">
                  <input
                    id="auto-refresh-toggle"
                    type="checkbox"
                    checked={autoRefresh}
                    onChange={(e) => setAutoRefresh(e.target.checked)}
                  />
                  Auto-Refresh (15s)
                </label>
                <button type="button" className="btn btn-sm" onClick={loadAll}>
                  Refresh
                </button>
                <button type="button" className="btn btn-sm btn-danger" onClick={handleSignOut}>
                  Sign Out
                </button>
              </>
            ) : null}
            <a href="/site" className="btn btn-sm">
              Website &amp; Pricing
            </a>
            <a href="/" className="btn btn-sm">
              Back to Studio
            </a>
          </div>
        </div>
      </header>

      <main className="main-container">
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

        {!authReady ? (
          <div className="panel">Checking admin session…</div>
        ) : !currentUser ? (
          <AuthGate
            bootstrapInfo={bootstrapInfo}
            onSignedIn={(user, nextRoles) => {
              setCurrentUser(user);
              if (nextRoles.length) setRoles(nextRoles);
              setErrorMsg("");
              setStatusMsg(`Welcome, ${user.display_name || user.email}.`);
            }}
          />
        ) : overview ? (
          <div className="admin-stack">
            <AlertsPanel
              alerts={overview.active_alerts || []}
              onAction={handleAlertAction}
              canManage={perms.has("alerts_manage")}
            />
            {perms.has("performance_manage") || perms.has("overview") ? (
              <PerformancePanel
                performance={overview.performance || {}}
                windowSeconds={windowSeconds}
                onWindowChange={setWindowSeconds}
              />
            ) : null}
            {perms.has("billing_manage") || perms.has("website_manage") || perms.has("overview") ? (
              <BillingSummaryPanel
                billing={overview.billing || {}}
                paymentsEnabled={Boolean(overview.config?.payments_enabled)}
                disclaimer={taxDisclaimer}
              />
            ) : null}
            {perms.has("billing_manage") || perms.has("website_manage") ? (
              <>
                <SubscriptionsPanel
                  subscriptions={subscriptions}
                  profiles={taxProfiles}
                  sellerCountry={sellerCountry}
                  onMutated={loadAll}
                  onError={setErrorMsg}
                  onStatus={setStatusMsg}
                />
                <PaymentsPanel
                  payments={payments}
                  profiles={taxProfiles}
                  sellerCountry={sellerCountry}
                  onMutated={loadAll}
                  onError={setErrorMsg}
                  onStatus={setStatusMsg}
                />
              </>
            ) : null}
            {perms.has("users_manage") ? (
              <UsersPanel roles={roles} onError={setErrorMsg} onStatus={setStatusMsg} />
            ) : null}
            {perms.has("audit_view") ? <AuditPanel logs={overview.recent_audit || []} /> : null}
          </div>
        ) : null}
      </main>
    </>
  );
}
