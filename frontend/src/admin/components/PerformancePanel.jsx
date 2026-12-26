export default function PerformancePanel({ performance = {}, windowSeconds, onWindowChange }) {
  const errPct = performance.error_rate_pct || 0;
  const p95 = performance.p95_latency_ms || 0;
  const kpis = [
    ["Availability", `${performance.availability_pct ?? 100}%`, errPct >= 5 ? "danger" : "ok"],
    ["Requests / min", performance.requests_per_min ?? 0, ""],
    ["5xx Error Rate", `${errPct}%`, errPct >= 5 ? "danger" : ""],
    ["P50 Latency", `${performance.p50_latency_ms ?? 0} ms`, ""],
    ["P95 Latency", `${p95} ms`, p95 >= 2000 ? "warn" : ""],
    ["P99 Latency", `${performance.p99_latency_ms ?? 0} ms`, ""],
    ["Uptime", `${performance.uptime_seconds ?? 0} s`, ""],
  ];
  const rows = performance.top_slow_endpoints || [];

  return (
    <section className="panel" aria-label="Performance telemetry">
      <div className="panel-header">
        <h2 className="panel-title">Live Performance &amp; SLA</h2>
        <select
          aria-label="Telemetry window"
          value={windowSeconds}
          onChange={(e) => onWindowChange(e.target.value)}
        >
          <option value="60">Last 1 min</option>
          <option value="300">Last 5 min</option>
          <option value="3600">Last 1 hour</option>
          <option value="86400">Last 24 hours</option>
        </select>
      </div>
      <div className="kpi-grid">
        {kpis.map(([label, val, tone]) => (
          <div key={label} className={`kpi-card${tone ? ` kpi-${tone}` : ""}`}>
            <div className="hint-text">{label}</div>
            <div className="kpi-value">{String(val)}</div>
          </div>
        ))}
      </div>
      <div className="data-table-wrap">
        <table>
          <caption className="sr-only">Slowest endpoints by P95 latency</caption>
          <thead>
            <tr>
              <th scope="col">Endpoint</th>
              <th scope="col">Requests</th>
              <th scope="col">5xx Errors</th>
              <th scope="col">Avg Latency</th>
              <th scope="col">P95 Latency</th>
            </tr>
          </thead>
          <tbody>
            {!rows.length ? (
              <tr>
                <td colSpan={5} className="hint-text">
                  No requests recorded in this window yet.
                </td>
              </tr>
            ) : (
              rows.map((r) => (
                <tr key={r.endpoint}>
                  <td>{r.endpoint}</td>
                  <td>{r.count}</td>
                  <td>{r.errors_5xx}</td>
                  <td>{r.avg_latency_ms} ms</td>
                  <td>{r.p95_latency_ms} ms</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
