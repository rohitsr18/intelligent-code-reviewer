import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest } from "../shared/api.js";
import AlertsPanel from "./components/AlertsPanel.jsx";
import AuditPanel from "./components/AuditPanel.jsx";
import BillingSummaryPanel from "./components/BillingSummaryPanel.jsx";
import PaymentsPanel from "./components/PaymentsPanel.jsx";
import PerformancePanel from "./components/PerformancePanel.jsx";
import SubscriptionsPanel from "./components/SubscriptionsPanel.jsx";

export default function AdminApp() {
  const [windowSeconds, setWindowSeconds] = useState("300");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [forbidden, setForbidden] = useState(false);
  const [overview, setOverview] = useState(null);
  const [taxProfiles, setTaxProfiles] = useState([]);
  const [sellerCountry, setSellerCountry] = useState("US");
  const [taxDisclaimer, setTaxDisclaimer] = useState("");
  const [subscriptions, setSubscriptions] = useState([]);
  const [payments, setPayments] = useState([]);
  const [errorMsg, setErrorMsg] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const profilesLoadedRef = useRef(false);

  const loadAll = useCallback(async () => {
    setErrorMsg("");
    try {
      const ovRes = await apiRequest(
        `/api/v1/admin/overview?window_seconds=${encodeURIComponent(windowSeconds)}`
      );
      if (ovRes.status === 401 || ovRes.status === 403) {
        setForbidden(true);
        setOverview(null);
        setAutoRefresh(false);
        return;
      }
      if (!ovRes.ok || !ovRes.data) throw new Error(`HTTP ${ovRes.status}`);
      setForbidden(false);
      setOverview(ovRes.data);

      const [subsRes, payRes, profRes] = await Promise.all([
        apiRequest("/api/v1/admin/subscriptions"),
        apiRequest("/api/v1/admin/payments?limit=50"),
        profilesLoadedRef.current
          ? Promise.resolve(null)
          : apiRequest("/api/v1/admin/tax-profiles"),
      ]);
      if (subsRes.ok && Array.isArray(subsRes.data)) setSubscriptions(subsRes.data);
      if (payRes.ok && Array.isArray(payRes.data)) setPayments(payRes.data);
      if (profRes && profRes.ok && profRes.data) {
        profilesLoadedRef.current = true;
        setTaxProfiles(profRes.data.profiles || []);
        setSellerCountry(profRes.data.seller_country || "US");
        setTaxDisclaimer(profRes.data.disclaimer || "");
      }
    } catch (err) {
      setErrorMsg(`Failed to refresh admin console: ${err.message || err}`);
    }
  }, [windowSeconds]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!autoRefresh || forbidden) return undefined;
    const id = setInterval(loadAll, 15000);
    return () => clearInterval(id);
  }, [autoRefresh, forbidden, loadAll]);

  const handleAlertAction = async (alertId, action) => {
    setErrorMsg("");
    try {
      const res = await apiRequest(
        `/api/v1/admin/alerts/${encodeURIComponent(alertId)}/${action}`,
        { method: "POST" }
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setStatusMsg(`Alert ${alertId} ${action}d.`);
      await loadAll();
    } catch (err) {
      setErrorMsg(`Alert update failed: ${err.message || err}`);
    }
  };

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
                24×7 Performance Monitoring, Multi-Currency Billing, Country Taxes &amp; Alerting
              </p>
            </div>
          </div>
          <div className="header-status-group">
            {overview?.admin_email ? (
              <span className="badge">{overview.admin_email} (admin)</span>
            ) : null}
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
        {forbidden ? (
          <div className="panel" role="alert">
            <h2>403 — Administrator Access Required</h2>
            <p className="hint-text">
              This console is restricted exclusively to users holding the <strong>admin</strong>{" "}
              role. Access attempts are audited.
            </p>
          </div>
        ) : null}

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

        {!forbidden && overview ? (
          <div className="admin-stack">
            <AlertsPanel alerts={overview.active_alerts || []} onAction={handleAlertAction} />
            <PerformancePanel
              performance={overview.performance || {}}
              windowSeconds={windowSeconds}
              onWindowChange={setWindowSeconds}
            />
            <BillingSummaryPanel
              billing={overview.billing || {}}
              paymentsEnabled={Boolean(overview.config?.payments_enabled)}
              disclaimer={taxDisclaimer}
            />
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
            <AuditPanel logs={overview.recent_audit || []} />
          </div>
        ) : null}
      </main>
    </>
  );
}
