export default function AuditPanel({ logs = [] }) {
  return (
    <section className="panel" aria-label="Admin audit trail">
      <div className="panel-header">
        <h2 className="panel-title">Admin Audit Log</h2>
      </div>
      <div className="data-table-wrap">
        <table>
          <caption className="sr-only">Recent administrative actions</caption>
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Actor</th>
              <th scope="col">Action</th>
              <th scope="col">Target</th>
            </tr>
          </thead>
          <tbody>
            {!logs.length ? (
              <tr>
                <td colSpan={4} className="hint-text">
                  No admin audit entries yet.
                </td>
              </tr>
            ) : (
              logs.map((entry, idx) => (
                <tr key={entry.audit_id || `${entry.timestamp}-${idx}`}>
                  <td>{entry.timestamp ? new Date(entry.timestamp).toLocaleString() : ""}</td>
                  <td>{entry.actor_email}</td>
                  <td>{entry.action}</td>
                  <td>{entry.target}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
