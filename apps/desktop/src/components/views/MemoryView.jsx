import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

export default function MemoryView({ serverUrl, token }) {
  const [rules, setRules] = useState([]);
  const [profiles, setProfiles] = useState([]);
  const [title, setTitle] = useState("");
  const [note, setNote] = useState("");
  const [orgId, setOrgId] = useState("default-org");
  const [profileName, setProfileName] = useState("");
  const [instructions, setInstructions] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [m, p] = await Promise.all([
        apiRequest(serverUrl, "/api/v1/rules/memory", { token }),
        apiRequest(serverUrl, "/api/v1/rules/prompts", { token }),
      ]);
      setRules(Array.isArray(m) ? m : []);
      setProfiles(Array.isArray(p) ? p : []);
    } catch (err) {
      setError(err?.message || "Unable to load Team Memory.");
    }
  }, [serverUrl, token]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function addPostmortem(e) {
    e.preventDefault();
    setNotice("");
    setError("");
    try {
      await apiRequest(serverUrl, "/api/v1/rules/postmortem", {
        method: "POST",
        body: { title, incident_note: note, language: "python", severity: "high" },
        token,
      });
      setTitle("");
      setNote("");
      setNotice("Saved postmortem rule into persistent Team Memory.");
      await refresh();
    } catch (err) {
      setError(err?.message || "Could not save rule (reviewer role required).");
    }
  }

  async function addProfile(e) {
    e.preventDefault();
    setNotice("");
    setError("");
    try {
      await apiRequest(serverUrl, "/api/v1/rules/prompts", {
        method: "POST",
        body: { org_id: orgId, name: profileName, instructions },
        token,
      });
      setProfileName("");
      setInstructions("");
      setNotice("Created custom review prompt profile.");
      await refresh();
    } catch (err) {
      setError(err?.message || "Could not create prompt profile.");
    }
  }

  return (
    <>
      <div className="view-header">
        <div>
          <h1>Team Memory &amp; Rules</h1>
          <p>Turn incident postmortems and repo conventions into persistent review rules.</p>
        </div>
        <button type="button" className="btn btn-sm" onClick={refresh}>
          Refresh
        </button>
      </div>

      {notice ? <div className="alert alert-ok">{notice}</div> : null}
      {error ? <div className="alert alert-danger">{error}</div> : null}

      <div className="grid-2">
        <form className="card" onSubmit={addPostmortem}>
          <h2 className="card-title">Add Postmortem Rule</h2>
          <label className="field">
            <span className="field-label">Title</span>
            <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Require timeout on downstream HTTP clients" required />
          </label>
          <label className="field">
            <span className="field-label">Incident Note</span>
            <textarea className="textarea" rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Describe the outage and preventive rule…" required />
          </label>
          <button type="submit" className="btn btn-primary">Save Postmortem Rule</button>
        </form>

        <form className="card" onSubmit={addProfile}>
          <h2 className="card-title">Custom Prompt Profile</h2>
          <div className="grid-2">
            <label className="field">
              <span className="field-label">Org ID</span>
              <input className="input mono" value={orgId} onChange={(e) => setOrgId(e.target.value)} required />
            </label>
            <label className="field">
              <span className="field-label">Profile Name</span>
              <input className="input" value={profileName} onChange={(e) => setProfileName(e.target.value)} placeholder="FinTech Strict Review" required />
            </label>
          </div>
          <label className="field">
            <span className="field-label">Instructions</span>
            <textarea className="textarea" rows={3} value={instructions} onChange={(e) => setInstructions(e.target.value)} placeholder="Flag missing auth checks, unbounded loops, and secret leaks…" required />
          </label>
          <button type="submit" className="btn btn-primary">Create Profile</button>
        </form>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-head">
            <h2 className="card-title">Saved Memory Rules</h2>
            <span className="pill mono">{rules.length}</span>
          </div>
          {rules.length === 0 ? (
            <div className="empty-state">
              <Icon name="brain" className="icon-svg icon-lg" />
              <p>No Team Memory rules recorded yet.</p>
            </div>
          ) : (
            rules.map((r, i) => (
              <div key={r.rule_id || i} className="finding-card">
                <strong className="finding-title">{r.title || r.rule_id}</strong>
                <p className="finding-desc">{r.description || r.pattern || r.instruction}</p>
              </div>
            ))
          )}
        </div>

        <div className="card">
          <div className="card-head">
            <h2 className="card-title">Prompt Profiles</h2>
            <span className="pill mono">{profiles.length}</span>
          </div>
          {profiles.length === 0 ? (
            <div className="empty-state">
              <p>No custom prompt profiles created yet.</p>
            </div>
          ) : (
            profiles.map((p) => (
              <div key={p.profile_id} className="finding-card">
                <strong className="finding-title">{p.name}</strong>
                <p className="finding-desc">{p.instructions}</p>
                <span className="finding-meta mono">{p.org_id}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </>
  );
}
