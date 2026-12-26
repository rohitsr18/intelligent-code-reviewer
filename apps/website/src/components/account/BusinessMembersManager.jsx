import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../../shared/api.js";

export default function BusinessMembersManager({ subscription, onUpdated }) {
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
