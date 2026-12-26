import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../shared/api.js";

export default function UsersPanel({ roles = [], onError, onStatus }) {
  const [users, setUsers] = useState([]);
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [password, setPassword] = useState("");
  const [accessRole, setAccessRole] = useState("website_manager");
  const [requireChange, setRequireChange] = useState(true);

  const loadUsers = useCallback(async () => {
    const res = await apiRequest("/api/v1/admin/users");
    if (res.ok && Array.isArray(res.data)) setUsers(res.data);
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const handleCreate = async (e) => {
    e.preventDefault();
    onError("");
    try {
      const res = await apiRequest("/api/v1/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          display_name: displayName.trim(),
          email: email.trim() || null,
          phone: phone.trim() || null,
          password,
          access_role: accessRole,
          require_password_change: requireChange,
        }),
      });
      if (!res.ok) {
        onError(`User rejected: ${JSON.stringify(res.data?.detail || res.status)}`);
        return;
      }
      onStatus(`Added ${res.data.display_name} (${res.data.role_label}).`);
      setDisplayName("");
      setEmail("");
      setPhone("");
      setPassword("");
      await loadUsers();
    } catch (err) {
      onError(`Create user failed: ${err.message || err}`);
    }
  };

  const handleUpdate = async (userId, payload) => {
    onError("");
    const res = await apiRequest(`/api/v1/admin/users/${encodeURIComponent(userId)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      onError(`Update failed: ${JSON.stringify(res.data?.detail || res.status)}`);
      return;
    }
    onStatus("User access updated (sessions revoked if downgraded/disabled).");
    await loadUsers();
  };

  const handleDelete = async (userId) => {
    onError("");
    const res = await apiRequest(`/api/v1/admin/users/${encodeURIComponent(userId)}`, {
      method: "DELETE",
    });
    if (!res.ok) {
      onError(`Delete failed: ${JSON.stringify(res.data?.detail || res.status)}`);
      return;
    }
    onStatus("User removed and active sessions revoked.");
    await loadUsers();
  };

  const roleOptions = roles.length
    ? roles
    : [
        { role: "super_admin", label: "Super Admin (Full Access)" },
        { role: "website_manager", label: "Website & Billing Manager" },
        { role: "perf_engineer", label: "Code Reviewer Performance Engineer" },
        { role: "support_viewer", label: "Support Viewer (Read-Only)" },
      ];

  return (
    <section className="panel" aria-label="Team access and roles">
      <div className="panel-header">
        <h2 className="panel-title">Team Access &amp; Roles (Super Admin)</h2>
        <span className="badge">{users.length} accounts</span>
      </div>

      <form className="form-grid form-grid-2" onSubmit={handleCreate}>
        <div className="field">
          <label htmlFor="usr-name">Display Name</label>
          <input
            id="usr-name"
            type="text"
            required
            maxLength={80}
            placeholder="Priya Sharma"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="usr-role">Access Role</label>
          <select id="usr-role" value={accessRole} onChange={(e) => setAccessRole(e.target.value)}>
            {roleOptions.map((r) => (
              <option key={r.role} value={r.role}>
                {r.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="usr-email">Email (email or phone required)</label>
          <input
            id="usr-email"
            type="text"
            maxLength={160}
            placeholder="priya@company.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="usr-phone">Phone E.164 (optional)</label>
          <input
            id="usr-phone"
            type="text"
            maxLength={24}
            placeholder="+919876543210"
            value={phone}
            onChange={(e) => setPhone(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="usr-password">Temporary Password (12+ chars, 3+ types)</label>
          <input
            id="usr-password"
            type="password"
            required
            minLength={12}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <label className="hint-text" htmlFor="usr-must-change">
            <input
              id="usr-must-change"
              type="checkbox"
              checked={requireChange}
              onChange={(e) => setRequireChange(e.target.checked)}
            />{" "}
            Require strong password change on first sign-in (expires every 45 days)
          </label>
        </div>
        <div className="action-row">
          <button type="submit" className="btn btn-sm btn-primary">
            Add Team User
          </button>
        </div>
      </form>

      <div className="data-table-wrap">
        <table>
          <caption className="sr-only">Admin team users and access roles</caption>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Email / Phone</th>
              <th scope="col">Role</th>
              <th scope="col">Permissions</th>
              <th scope="col">Status</th>
              <th scope="col">Password Policy</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {!users.length ? (
              <tr>
                <td colSpan={7} className="hint-text">
                  No password-based admin accounts yet.
                </td>
              </tr>
            ) : (
              users.map((u) => (
                <tr key={u.user_id}>
                  <td>{u.display_name}</td>
                  <td>
                    {[u.email, u.phone_masked].filter(Boolean).join(" / ") || "—"}
                  </td>
                  <td>
                    <select
                      aria-label={`Role for ${u.display_name}`}
                      value={u.access_role}
                      onChange={(e) => handleUpdate(u.user_id, { access_role: e.target.value })}
                    >
                      {roleOptions.map((r) => (
                        <option key={r.role} value={r.role}>
                          {r.role}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>{(u.permissions || []).join(", ")}</td>
                  <td>{u.is_active ? "active" : "disabled"}</td>
                  <td>
                    {u.must_change_password ? (
                      <span className="badge badge-warn">Temp PW — must change</span>
                    ) : u.password_expired ? (
                      <span className="badge badge-warn">Expired</span>
                    ) : (
                      <span className="hint-text">Expires in {u.password_days_remaining}d</span>
                    )}
                  </td>
                  <td>
                    <div className="meta-chips">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => handleUpdate(u.user_id, { is_active: !u.is_active })}
                      >
                        {u.is_active ? "Disable" : "Enable"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={() => handleDelete(u.user_id)}
                      >
                        Remove
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
