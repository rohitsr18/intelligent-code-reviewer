import { useCallback, useEffect, useMemo, useState } from "react";
import AuthGate from "./components/AuthGate.jsx";
import { CodeClapMark, CodeClapWordmark } from "./components/CodeClapLogo.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import { Icon } from "./components/Icons.jsx";
import DashboardsView from "./components/views/DashboardsView.jsx";
import MemoryView from "./components/views/MemoryView.jsx";
import QualityView from "./components/views/QualityView.jsx";
import ReviewView from "./components/views/ReviewView.jsx";
import SecurityView from "./components/views/SecurityView.jsx";
import SettingsView from "./components/views/SettingsView.jsx";
import WorkflowView from "./components/views/WorkflowView.jsx";
import {
  SAMPLE_WORKSPACE_FILES,
  apiRequest,
  getBridge,
  normalizeServerUrl,
} from "./shared/bridge.js";

const NAV_ITEMS = [
  { id: "review", label: "Studio Review", icon: "review", hint: "Code & diff review" },
  { id: "security", label: "Security Suite", icon: "shield", hint: "SAST, MCP, IaC, SCA, SBOM" },
  { id: "quality", label: "Quality & Risk", icon: "gauge", hint: "Slop, complexity, blast radius" },
  { id: "workflow", label: "PR & Auto-Fix", icon: "git", hint: "Chat, Jira, batch fixes" },
  { id: "memory", label: "Team Memory", icon: "brain", hint: "Postmortem & prompt rules" },
  { id: "dashboards", label: "Dashboards", icon: "chart", hint: "Live scores & exports" },
  { id: "settings", label: "Settings", icon: "settings", hint: "Engine, hooks, account" },
];

export default function DesktopApp() {
  const bridge = getBridge();
  const [appInfo, setAppInfo] = useState({ platform: "web", version: "1.0.0", isDesktop: false });
  const [theme, setTheme] = useState("dark");
  const [serverUrl, setServerUrl] = useState(() => normalizeServerUrl(""));
  const [token, setToken] = useState("");
  const [user, setUser] = useState(null);
  const [entitlement, setEntitlement] = useState(null);
  const [engineReady, setEngineReady] = useState(false);

  const [view, setView] = useState("review");
  const [sidebarTab, setSidebarTab] = useState("files");
  const [showSidebar, setShowSidebar] = useState(true);
  const [showInspector, setShowInspector] = useState(true);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [workspace, setWorkspace] = useState(null);
  const [files, setFiles] = useState(SAMPLE_WORKSPACE_FILES);
  const [fileQuery, setFileQuery] = useState("");
  const [filename, setFilename] = useState(SAMPLE_WORKSPACE_FILES[0].path);
  const [code, setCode] = useState(SAMPLE_WORKSPACE_FILES[0].content);

  const [models, setModels] = useState([]);
  const [threads, setThreads] = useState([]);
  const [activeReview, setActiveReview] = useState(null);
  const [options, setOptions] = useState({
    modelInversion: true,
    tier1Only: true,
    compressContext: true,
    quietMode: true,
    evidenceGate: true,
    authorModel: "auto",
    model: "",
  });

  const checkHealth = useCallback(async (url) => {
    try {
      await apiRequest(url, "/health/live");
      setEngineReady(true);
      return true;
    } catch {
      setEngineReady(false);
      return false;
    }
  }, []);

  useEffect(() => {
    checkHealth(serverUrl);
    const id = setInterval(() => checkHealth(serverUrl), 15000);
    return () => clearInterval(id);
  }, [checkHealth, serverUrl]);

  useEffect(() => {
    if (!bridge) return;
    let active = true;
    (async () => {
      try {
        const info = await bridge.getAppInfo();
        if (active && info) setAppInfo(info);
        const saved = await bridge.getToken();
        if (active && saved) {
          const ent = await apiRequest(serverUrl, "/api/v1/public/account/entitlement", {
            token: saved,
          });
          if (active) {
            setToken(saved);
            setEntitlement(ent);
          }
        }
      } catch {
        // Stay signed out fail-closed.
      }
    })();
    return () => {
      active = false;
    };
  }, [bridge, serverUrl]);

  useEffect(() => {
    if (!token || !entitlement?.has_active_subscription) return;
    apiRequest(serverUrl, "/api/v1/review/models", { token })
      .then((res) => setModels(Array.isArray(res) ? res : res?.models || []))
      .catch(() => setModels([]));
  }, [serverUrl, token, entitlement]);

  const handleOpenWorkspace = useCallback(async () => {
    if (!bridge) return;
    const picked = await bridge.selectWorkspace();
    if (!picked) return;
    setWorkspace(picked);
    const list = await bridge.listWorkspaceFiles(picked.path);
    setFiles(Array.isArray(list) ? list : []);
    setSidebarTab("files");
    setShowSidebar(true);
  }, [bridge]);

  const handleLoadGitDiff = useCallback(async () => {
    if (!bridge || !workspace?.path) return;
    const res = await bridge.runGitDiff(workspace.path, "HEAD");
    if (res?.diff) {
      setFilename(`${workspace.name}.diff`);
      setCode(res.diff);
      setView("review");
    }
  }, [bridge, workspace]);

  const handleSignOut = useCallback(async () => {
    if (bridge) await bridge.clearToken();
    setToken("");
    setUser(null);
    setEntitlement(null);
    setActiveReview(null);
    setModels([]);
  }, [bridge]);

  const handleStartEngine = useCallback(async () => {
    if (!bridge) return;
    await bridge.startLocalEngine();
    setTimeout(() => checkHealth(serverUrl), 1800);
  }, [bridge, checkHealth, serverUrl]);

  const handleStopEngine = useCallback(async () => {
    if (!bridge) return;
    await bridge.stopLocalEngine();
    setEngineReady(false);
  }, [bridge]);

  const commands = useMemo(
    () => [
      ...NAV_ITEMS.map((n) => ({
        id: `nav-${n.id}`,
        label: `Go to ${n.label}`,
        hint: n.hint,
        group: "Navigation",
        action: () => setView(n.id),
      })),
      ...(bridge
        ? [
            {
              id: "act-workspace",
              label: "Open Repository Workspace",
              shortcut: "⌘O",
              group: "Workspace",
              action: handleOpenWorkspace,
            },
            {
              id: "act-diff",
              label: "Load Active Git Diff",
              group: "Workspace",
              action: handleLoadGitDiff,
            },
          ]
        : []),
      {
        id: "act-theme",
        label: theme === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme",
        shortcut: "⌘⇧L",
        group: "View",
        action: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
      },
      {
        id: "act-inspector",
        label: showInspector ? "Hide Inspector Panel" : "Show Inspector Panel",
        shortcut: "⌘I",
        group: "View",
        action: () => setShowInspector((s) => !s),
      },
      {
        id: "act-signout",
        label: "Sign Out",
        group: "Account",
        action: handleSignOut,
      },
    ],
    [bridge, handleLoadGitDiff, handleOpenWorkspace, handleSignOut, showInspector, theme]
  );

  useEffect(() => {
    function onKey(e) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "i") {
        e.preventDefault();
        setShowInspector((v) => !v);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!bridge) return;
    return bridge.onMenuCommand((cmd) => {
      if (cmd === "settings") setView("settings");
      else if (cmd === "open-workspace") handleOpenWorkspace();
      else if (cmd === "command-palette") setPaletteOpen((v) => !v);
      else if (cmd === "toggle-inspector") setShowInspector((v) => !v);
      else if (cmd === "toggle-theme") setTheme((t) => (t === "dark" ? "light" : "dark"));
      else if (cmd === "sign-out") handleSignOut();
    });
  }, [bridge, handleOpenWorkspace, handleSignOut]);

  async function selectFile(item) {
    if (item.type === "dir") return;
    if (item.content != null) {
      setFilename(item.path);
      setCode(item.content);
      return;
    }
    if (bridge && workspace?.path) {
      const loaded = await bridge.readWorkspaceFile(workspace.path, item.path);
      setFilename(loaded.path);
      setCode(loaded.content);
    }
  }

  function onReviewComplete(res) {
    setActiveReview(res);
    setThreads((prev) => [
      {
        review_id: res.review_id,
        filename: res.filename || filename,
        score: res.analysis?.overall_score ?? 0,
        findings: res.analysis?.findings?.length ?? 0,
        at: new Date().toLocaleTimeString(),
        data: res,
      },
      ...prev.slice(0, 29),
    ]);
  }

  const filteredFiles = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    return files
      .filter((f) => f.type === "file")
      .filter((f) => !q || f.path.toLowerCase().includes(q));
  }, [fileQuery, files]);

  const themeClass = theme === "light" ? "theme-light" : "";
  const isMac = appInfo.platform === "darwin";

  if (!token || !entitlement?.has_active_subscription) {
    return (
      <div className={themeClass}>
        <AuthGate
          serverUrl={serverUrl}
          onServerUrlChange={setServerUrl}
          engineReady={engineReady}
          onStartEngine={handleStartEngine}
          lockedEntitlement={token ? entitlement : null}
          onAuthenticated={({ serverUrl: nextUrl, token: nextTok, user: nextUser, entitlement: nextEnt }) => {
            setServerUrl(nextUrl);
            setToken(nextTok);
            setUser(nextUser);
            setEntitlement(nextEnt);
          }}
          onSignOut={handleSignOut}
        />
      </div>
    );
  }

  const bodyCls = `studio-body${showSidebar ? "" : " no-sidebar"}${showInspector ? "" : " no-inspector"}`;
  const analysis = activeReview?.analysis;

  return (
    <div className={`studio-shell ${themeClass}`}>
      <header className={`titlebar${isMac && bridge ? " is-mac" : ""}`}>
        <div className="titlebar-group">
          <div className="brand-inline">
            <CodeClapMark />
            <CodeClapWordmark />
          </div>
          <span className="pill pill-brand mono">Studio</span>
          <span className="titlebar-crumb mono">
            {workspace ? workspace.name : "sample-workspace"} / {filename}
          </span>
        </div>

        <div className="titlebar-group">
          <button type="button" className="cmd-trigger" onClick={() => setPaletteOpen(true)}>
            <span>Search commands…</span>
            <span className="kbd">{isMac ? "⌘K" : "Ctrl K"}</span>
          </button>
        </div>

        <div className="titlebar-group">
          <span className="pill pill-ok mono">
            {options.modelInversion ? "Cross-Model ON" : "Standard"}
          </span>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label="Toggle sidebar"
            onClick={() => setShowSidebar((v) => !v)}
          >
            <Icon name="sidebar" />
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label="Toggle inspector"
            onClick={() => setShowInspector((v) => !v)}
          >
            <Icon name="panel" />
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label="Toggle color theme"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            <Icon name={theme === "dark" ? "sun" : "moon"} />
          </button>
          {bridge && !isMac ? (
            <div className="win-controls">
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => bridge.windowAction("minimize")}>—</button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => bridge.windowAction("maximize")}>□</button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => bridge.windowAction("close")}>×</button>
            </div>
          ) : null}
        </div>
      </header>

      <div className={bodyCls}>
        <nav className="activity-rail" aria-label="Studio navigation">
          <div className="rail-stack">
            {NAV_ITEMS.slice(0, 6).map((item) => (
              <button
                key={item.id}
                type="button"
                title={item.label}
                aria-label={item.label}
                className={`rail-btn${view === item.id ? " is-active" : ""}`}
                onClick={() => setView(item.id)}
              >
                <Icon name={item.icon} />
              </button>
            ))}
          </div>
          <div className="rail-stack">
            <button
              type="button"
              title="Settings & Engine"
              aria-label="Settings & Engine"
              className={`rail-btn${view === "settings" ? " is-active" : ""}`}
              onClick={() => setView("settings")}
            >
              <Icon name="settings" />
            </button>
            <button
              type="button"
              title="Sign Out"
              aria-label="Sign Out"
              className="rail-btn"
              onClick={handleSignOut}
            >
              <Icon name="logout" />
            </button>
          </div>
        </nav>

        {showSidebar ? (
          <aside className="sidebar">
            <div className="sidebar-head">
              <div className="tabs">
                <button
                  type="button"
                  className={`tab${sidebarTab === "files" ? " is-active" : ""}`}
                  onClick={() => setSidebarTab("files")}
                >
                  Files
                </button>
                <button
                  type="button"
                  className={`tab${sidebarTab === "threads" ? " is-active" : ""}`}
                  onClick={() => setSidebarTab("threads")}
                >
                  Threads ({threads.length})
                </button>
              </div>
              {bridge ? (
                <button
                  type="button"
                  className="btn btn-ghost btn-icon"
                  title="Open Workspace Folder"
                  aria-label="Open Workspace Folder"
                  onClick={handleOpenWorkspace}
                >
                  <Icon name="folder" className="icon-svg icon-sm" />
                </button>
              ) : null}
            </div>

            {sidebarTab === "files" ? (
              <>
                <div className="sidebar-search">
                  <input
                    className="input"
                    value={fileQuery}
                    onChange={(e) => setFileQuery(e.target.value)}
                    placeholder="Filter workspace files…"
                  />
                </div>
                <div className="sidebar-scroll">
                  {filteredFiles.map((f) => (
                    <button
                      key={f.path}
                      type="button"
                      className={`tree-item${filename === f.path ? " is-active" : ""}`}
                      onClick={() => selectFile(f)}
                    >
                      <span className="status-item tree-label">
                        <Icon name="file" className="icon-svg icon-sm" />
                        <span className="tree-label mono">{f.path}</span>
                      </span>
                    </button>
                  ))}
                </div>
              </>
            ) : (
              <div className="sidebar-scroll">
                {threads.length === 0 ? (
                  <div className="empty-state">
                    <p>Run a review to build your session thread history.</p>
                  </div>
                ) : (
                  threads.map((t) => (
                    <button
                      key={t.review_id}
                      type="button"
                      className={`thread-card${activeReview?.review_id === t.review_id ? " is-active" : ""}`}
                      onClick={() => {
                        setActiveReview(t.data);
                        setView("review");
                      }}
                    >
                      <div className="thread-card-top">
                        <span className="tree-label mono">{t.filename}</span>
                        <span className="pill mono">{t.score}</span>
                      </div>
                      <span className="thread-card-sub">
                        {t.findings} finding(s) · {t.at}
                      </span>
                    </button>
                  ))
                )}
              </div>
            )}
          </aside>
        ) : null}

        <main className="canvas">
          {view === "review" ? (
            <ReviewView
              serverUrl={serverUrl}
              token={token}
              code={code}
              filename={filename}
              onCodeChange={setCode}
              onFilenameChange={setFilename}
              models={models}
              activeReview={activeReview}
              onReviewComplete={onReviewComplete}
              onLoadGitDiff={handleLoadGitDiff}
              hasDesktopBridge={Boolean(bridge && workspace)}
              options={options}
              onOptionsChange={setOptions}
            />
          ) : null}
          {view === "security" ? (
            <SecurityView serverUrl={serverUrl} token={token} code={code} filename={filename} />
          ) : null}
          {view === "quality" ? (
            <QualityView serverUrl={serverUrl} token={token} code={code} filename={filename} />
          ) : null}
          {view === "workflow" ? (
            <WorkflowView serverUrl={serverUrl} token={token} code={code} filename={filename} />
          ) : null}
          {view === "memory" ? <MemoryView serverUrl={serverUrl} token={token} /> : null}
          {view === "dashboards" ? <DashboardsView serverUrl={serverUrl} token={token} /> : null}
          {view === "settings" ? (
            <SettingsView
              serverUrl={serverUrl}
              onServerUrlChange={setServerUrl}
              engineReady={engineReady}
              onStartEngine={handleStartEngine}
              onStopEngine={handleStopEngine}
              workspace={workspace}
              entitlement={entitlement}
              user={user}
              theme={theme}
              onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              onSignOut={handleSignOut}
            />
          ) : null}
        </main>

        {showInspector ? (
          <aside className="inspector" aria-label="Live Review Inspector">
            <div className="sidebar-title">Inspector</div>

            <div className="inspector-section">
              <div className="inspector-kv">
                <span>Quality Score</span>
                <strong className="mono">{analysis ? `${analysis.overall_score}/100` : "—"}</strong>
              </div>
              <div className="inspector-kv">
                <span>DLP Redactions</span>
                <strong className="mono">{activeReview?.redactions_count ?? 0}</strong>
              </div>
              <div className="inspector-kv">
                <span>Findings</span>
                <strong className="mono">{analysis?.findings?.length ?? 0}</strong>
              </div>
              <div className="inspector-kv">
                <span>Model Engine</span>
                <strong className="mono">{analysis?.model_used || (options.tier1Only ? "tier1" : "auto")}</strong>
              </div>
              <div className="inspector-kv">
                <span>Language</span>
                <strong className="mono">{activeReview?.language || "auto"}</strong>
              </div>
            </div>

            <div className="inspector-section">
              <div className="sidebar-title">Active Guardrails</div>
              <div className="inspector-kv">
                <span>Model Inversion</span>
                <span className={`pill mono ${options.modelInversion ? "pill-ok" : ""}`}>
                  {options.modelInversion ? "ON" : "OFF"}
                </span>
              </div>
              <div className="inspector-kv">
                <span>Quiet Mode</span>
                <span className={`pill mono ${options.quietMode ? "pill-ok" : ""}`}>
                  {options.quietMode ? "ON" : "OFF"}
                </span>
              </div>
              <div className="inspector-kv">
                <span>Evidence Gate</span>
                <span className={`pill mono ${options.evidenceGate ? "pill-ok" : ""}`}>
                  {options.evidenceGate ? "ON" : "OFF"}
                </span>
              </div>
              <div className="inspector-kv">
                <span>AST Compression</span>
                <span className={`pill mono ${options.compressContext ? "pill-ok" : ""}`}>
                  {options.compressContext ? "ON" : "OFF"}
                </span>
              </div>
            </div>

            <div className="inspector-section">
              <div className="sidebar-title">Quick Launch</div>
              <button type="button" className="btn btn-sm" onClick={() => setView("security")}>
                <Icon name="shield" className="icon-svg icon-sm" />
                Open Security Suite
              </button>
              <button type="button" className="btn btn-sm" onClick={() => setView("quality")}>
                <Icon name="gauge" className="icon-svg icon-sm" />
                Open Quality &amp; Risk
              </button>
              <button type="button" className="btn btn-sm" onClick={() => setView("dashboards")}>
                <Icon name="chart" className="icon-svg icon-sm" />
                Live F1 &amp; Recall
              </button>
            </div>
          </aside>
        ) : null}
      </div>

      <footer className="statusbar mono">
        <div className="status-group">
          <span className="status-item">
            <span className={`dot ${engineReady ? "dot-ok" : "dot-warn"}`} />
            {engineReady ? "Engine Live" : "Engine Offline"}
          </span>
          <span className="status-item">DLP Active (21 classes)</span>
          <span className="status-item">{entitlement?.status || "active"}</span>
        </div>
        <div className="status-group">
          <span className="status-item">{appInfo.platform}</span>
          <span className="status-item">CodeClap Studio v{appInfo.version}</span>
        </div>
      </footer>

      <CommandPalette
        open={paletteOpen}
        commands={commands}
        onClose={() => setPaletteOpen(false)}
        onSelect={(cmd) => cmd.action()}
      />
    </div>
  );
}
