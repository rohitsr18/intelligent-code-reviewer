import { useState } from "react";
import { apiRequest } from "../../shared/bridge.js";
import { Icon } from "../Icons.jsx";

export default function WorkflowView({ serverUrl, token, code, filename }) {
  const [tab, setTab] = useState("chat");
  const [question, setQuestion] = useState("What risks or edge cases should reviewers check?");
  const [messages, setMessages] = useState([]);
  const [ticketKey, setTicketKey] = useState("CC-101");
  const [ticketSummary, setTicketSummary] = useState("Add safe timeout enforcement");
  const [provider, setProvider] = useState("github");
  const [suggestedCode, setSuggestedCode] = useState("return httpx.get(url, timeout=10.0)");
  const [output, setOutput] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function askChat(e) {
    e.preventDefault();
    if (!question.trim()) return;
    setError("");
    setBusy(true);
    const q = question.trim();
    setMessages((m) => [...m, { role: "user", text: q }]);
    try {
      const res = await apiRequest(serverUrl, "/api/v1/review/pr-chat", {
        method: "POST",
        body: { question: q, diff_text: code, file_path: filename || "snippet.py" },
        token,
      });
      setMessages((m) => [...m, { role: "ai", text: res.answer || JSON.stringify(res) }]);
      setQuestion("");
    } catch (err) {
      setError(err?.message || "PR chat failed.");
    } finally {
      setBusy(false);
    }
  }

  async function runAction(kind) {
    setError("");
    setOutput(null);
    setBusy(true);
    try {
      if (kind === "jira") {
        setOutput(
          await apiRequest(serverUrl, "/api/v1/review/jira-scope", {
            method: "POST",
            body: {
              ticket_key: ticketKey,
              summary: ticketSummary,
              changed_files: [filename || "snippet.py"],
              diff_text: code,
            },
            token,
          })
        );
      } else if (kind === "batch") {
        setOutput(
          await apiRequest(serverUrl, "/api/v1/autofix/batch-plan", {
            method: "POST",
            body: { files: [{ path: filename || "snippet.py", content: code }] },
            token,
          })
        );
      } else if (kind === "suggestion") {
        setOutput(
          await apiRequest(serverUrl, "/api/v1/integrations/suggestion", {
            method: "POST",
            body: {
              provider,
              suggested_code: suggestedCode,
              explanation: "Apply verified CodeClap fix.",
            },
            token,
          })
        );
      } else {
        setOutput(
          await apiRequest(serverUrl, "/api/v1/review/auto-resolve", {
            method: "POST",
            body: { previous_findings: [], current_findings: [] },
            token,
          })
        );
      }
    } catch (err) {
      setError(err?.message || "Action failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="view-header">
        <div>
          <h1>PR &amp; Auto-Fix</h1>
          <p>Diff Q&amp;A chat, Jira scope validation, batch auto-fix plans, and one-click suggestions.</p>
        </div>
      </div>

      <div className="tabs" role="tablist">
        <button type="button" role="tab" aria-selected={tab === "chat"} className={`tab${tab === "chat" ? " is-active" : ""}`} onClick={() => setTab("chat")}>PR Diff Chat</button>
        <button type="button" role="tab" aria-selected={tab === "jira"} className={`tab${tab === "jira" ? " is-active" : ""}`} onClick={() => setTab("jira")}>Jira Scope</button>
        <button type="button" role="tab" aria-selected={tab === "batch"} className={`tab${tab === "batch" ? " is-active" : ""}`} onClick={() => setTab("batch")}>Batch Auto-Fix</button>
        <button type="button" role="tab" aria-selected={tab === "suggest"} className={`tab${tab === "suggest" ? " is-active" : ""}`} onClick={() => setTab("suggest")}>Committable Suggestion</button>
      </div>

      {error ? (
        <div className="alert alert-danger" role="alert">
          {error}
        </div>
      ) : null}

      {tab === "chat" ? (
        <div className="card">
          <div className="pane-scroll">
            {messages.length === 0 ? (
              <div className="empty-state">
                <Icon name="git" className="icon-svg icon-lg" />
                <strong>Ask about the active diff or file</strong>
                <p>Context is scoped to {filename || "your active buffer"}.</p>
              </div>
            ) : (
              messages.map((m, i) => (
                <div key={i} className={`chat-bubble ${m.role === "user" ? "chat-bubble-user" : "chat-bubble-ai"}`}>
                  {m.text}
                </div>
              ))
            )}
          </div>
          <form className="toolbar" onSubmit={askChat}>
            <input
              className="input"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask a question about this diff…"
            />
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? "Thinking…" : "Ask"}
            </button>
          </form>
        </div>
      ) : null}

      {tab === "jira" ? (
        <div className="card">
          <div className="grid-2">
            <label className="field">
              <span className="field-label">Ticket Key</span>
              <input className="input mono" value={ticketKey} onChange={(e) => setTicketKey(e.target.value)} />
            </label>
            <label className="field">
              <span className="field-label">Summary</span>
              <input className="input" value={ticketSummary} onChange={(e) => setTicketSummary(e.target.value)} />
            </label>
          </div>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => runAction("jira")}>
            Validate Scope Alignment
          </button>
          {output ? <pre className="code-pre">{JSON.stringify(output, null, 2)}</pre> : null}
        </div>
      ) : null}

      {tab === "batch" ? (
        <div className="card">
          <p className="finding-desc">
            Builds syntax-checked patch plans across the active file without blindly mutating your
            disk.
          </p>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => runAction("batch")}>
            Generate Batch Auto-Fix Plan
          </button>
          {output ? <pre className="code-pre">{JSON.stringify(output, null, 2)}</pre> : null}
        </div>
      ) : null}

      {tab === "suggest" ? (
        <div className="card">
          <div className="grid-2">
            <label className="field">
              <span className="field-label">Git Platform</span>
              <select className="select" value={provider} onChange={(e) => setProvider(e.target.value)}>
                <option value="github">GitHub</option>
                <option value="gitlab">GitLab</option>
                <option value="bitbucket">Bitbucket</option>
                <option value="azure_devops">Azure DevOps</option>
              </select>
            </label>
          </div>
          <label className="field">
            <span className="field-label">Replacement Code</span>
            <textarea className="textarea" rows={4} value={suggestedCode} onChange={(e) => setSuggestedCode(e.target.value)} />
          </label>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => runAction("suggestion")}>
            Format One-Click Suggestion
          </button>
          {output ? <pre className="code-pre">{output.markdown || JSON.stringify(output, null, 2)}</pre> : null}
        </div>
      ) : null}
    </>
  );
}
