export default function AlertsPanel({ alerts = [], onAction, canManage = true }) {
  return (
    <section className="panel" aria-label="Active alerts">
      <div className="panel-header">
        <h2 className="panel-title">24×7 Active Alerts</h2>
        <span className="badge">{alerts.length}</span>
      </div>
      <div className="admin-stack-sm">
        {!alerts.length ? (
          <div className="alert alert-ok">All systems nominal — zero active alerts.</div>
        ) : (
          alerts.map((a) => {
            const sevClass =
              a.severity === "critical"
                ? "alert-danger"
                : a.severity === "warning"
                  ? "alert-warn"
                  : "alert-info";
            return (
              <div key={a.alert_id} className={`alert ${sevClass} alert-row`}>
                <div>
                  <strong>
                    [{String(a.severity || "").toUpperCase()}] {a.title}
                  </strong>
                  <p className="hint-text">
                    {a.message} ({a.status})
                  </p>
                </div>
                <div className="meta-chips">
                  {canManage && a.status === "active" ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onAction(a.alert_id, "acknowledge")}
                    >
                      Acknowledge
                    </button>
                  ) : null}
                  {canManage ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() => onAction(a.alert_id, "resolve")}
                    >
                      Resolve
                    </button>
                  ) : null}
                </div>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
