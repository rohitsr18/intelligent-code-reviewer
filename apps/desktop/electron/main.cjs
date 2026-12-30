"use strict";

const { app, BrowserWindow, Menu, dialog, ipcMain, safeStorage, session, shell } = require("electron");
const { execFile, spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");

const execFileAsync = promisify(execFile);

const MAX_FILE_BYTES = 500_000;
const MAX_TREE_ENTRIES = 600;
const MAX_DIFF_CHARS = 250_000;
const IGNORED_DIRS = new Set([
  ".git",
  ".venv",
  "venv",
  "node_modules",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  "dist",
  "build",
  "release",
  ".next",
]);
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/~^-]{1,80}$/;

const TOKEN_STORE_FILE = path.join(app.getPath("userData"), "session.vault");
let mainWindow = null;
let engineProc = null;

function isAllowedServerUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || "").trim());
    const host = (parsed.hostname || "").toLowerCase();
    if (parsed.protocol === "https:") return true;
    return parsed.protocol === "http:" && (host === "127.0.0.1" || host === "localhost");
  } catch {
    return false;
  }
}

function assertContainedPath(rootDir, targetRel) {
  const realRoot = fs.realpathSync(rootDir);
  if (typeof targetRel !== "string" || !targetRel || targetRel.includes("\0")) {
    throw new Error("Invalid relative file path.");
  }
  const normalized = path.normalize(targetRel).replace(/^(\.\.(\/|\\|$))+/, "");
  const resolved = path.resolve(realRoot, normalized);
  const realTarget = fs.realpathSync(resolved);
  const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  if (realTarget !== realRoot && !realTarget.startsWith(prefix)) {
    throw new Error("Path escapes the active workspace.");
  }
  return realTarget;
}

function walkWorkspace(rootDir, currentDir, relPrefix, out) {
  if (out.length >= MAX_TREE_ENTRIES) return;
  let entries = [];
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }
  entries.sort((a, b) => {
    if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  for (const entry of entries) {
    if (out.length >= MAX_TREE_ENTRIES) break;
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const nextRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      out.push({ path: nextRel, name: entry.name, type: "dir" });
      walkWorkspace(rootDir, path.join(currentDir, entry.name), nextRel, out);
    } else if (entry.isFile()) {
      const nextRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      let size = 0;
      try {
        size = fs.statSync(path.join(currentDir, entry.name)).size;
      } catch {
        size = 0;
      }
      out.push({ path: nextRel, name: entry.name, type: "file", size });
    }
  }
}

function locateEngineDir() {
  const candidates = [
    path.join(process.resourcesPath || "", "engine"),
    path.resolve(__dirname, "../../.."),
  ];
  for (const cand of candidates) {
    if (cand && fs.existsSync(path.join(cand, "app", "main.py"))) {
      return cand;
    }
  }
  return null;
}

function locatePythonBin(engineDir) {
  const winVenv = path.join(engineDir, ".venv", "Scripts", "python.exe");
  const unixVenv = path.join(engineDir, ".venv", "bin", "python");
  if (process.platform === "win32" && fs.existsSync(winVenv)) return winVenv;
  if (process.platform !== "win32" && fs.existsSync(unixVenv)) return unixVenv;
  return process.platform === "win32" ? "python" : "python3";
}

function stopLocalEngine() {
  if (engineProc && !engineProc.killed) {
    try {
      engineProc.kill("SIGTERM");
    } catch {
      // Ignore already-exited process.
    }
  }
  engineProc = null;
}

function sendMenuCommand(cmd) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send("codeclap:menu-command", cmd);
  }
}

function buildAppMenu() {
  const isMac = process.platform === "darwin";
  const template = [
    ...(isMac
      ? [
          {
            label: "CodeClap Studio",
            submenu: [
              { role: "about" },
              { type: "separator" },
              { label: "Settings…", accelerator: "CmdOrCtrl+,", click: () => sendMenuCommand("settings") },
              { type: "separator" },
              { role: "hide" },
              { role: "hideOthers" },
              { role: "unhide" },
              { type: "separator" },
              { role: "quit" },
            ],
          },
        ]
      : []),
    {
      label: "File",
      submenu: [
        { label: "Open Workspace…", accelerator: "CmdOrCtrl+O", click: () => sendMenuCommand("open-workspace") },
        { label: "Run Review", accelerator: "CmdOrCtrl+Enter", click: () => sendMenuCommand("run-review") },
        { label: "Command Palette", accelerator: "CmdOrCtrl+K", click: () => sendMenuCommand("command-palette") },
        { type: "separator" },
        isMac ? { role: "close" } : { role: "quit" },
      ],
    },
    {
      label: "Edit",
      submenu: [
        { role: "undo" },
        { role: "redo" },
        { type: "separator" },
        { role: "cut" },
        { role: "copy" },
        { role: "paste" },
        { role: "selectAll" },
      ],
    },
    {
      label: "View",
      submenu: [
        { label: "Toggle Inspector", accelerator: "CmdOrCtrl+I", click: () => sendMenuCommand("toggle-inspector") },
        { label: "Toggle Theme", accelerator: "CmdOrCtrl+Shift+L", click: () => sendMenuCommand("toggle-theme") },
        { type: "separator" },
        { role: "resetZoom" },
        { role: "zoomIn" },
        { role: "zoomOut" },
        { role: "togglefullscreen" },
      ],
    },
    {
      label: "Account",
      submenu: [
        { label: "Sign Out", click: () => sendMenuCommand("sign-out") },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function registerSecurityHeaders() {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    const csp = [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data: blob:",
      "font-src 'self'",
      "connect-src 'self' http://127.0.0.1:8080 http://localhost:8080 https:",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; ");
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        "Content-Security-Policy": [csp],
        "X-Content-Type-Options": ["nosniff"],
        "X-Frame-Options": ["DENY"],
      },
    });
  });
}

function registerIpcHandlers() {
  ipcMain.handle("codeclap:get-app-info", () => ({
    isDesktop: true,
    product: "CodeClap Studio",
    version: app.getVersion(),
    platform: process.platform,
    arch: process.arch,
    electron: process.versions.electron,
    safeStorageAvailable: safeStorage.isEncryptionAvailable(),
  }));

  ipcMain.handle("codeclap:select-workspace", async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: "Open Repository Workspace",
      properties: ["openDirectory"],
    });
    if (res.canceled || !res.filePaths || res.filePaths.length === 0) {
      return null;
    }
    const dir = res.filePaths[0];
    return { path: dir, name: path.basename(dir) };
  });

  ipcMain.handle("codeclap:list-workspace-files", (_evt, rootDir) => {
    if (typeof rootDir !== "string" || !rootDir || !fs.existsSync(rootDir)) {
      return [];
    }
    const realRoot = fs.realpathSync(rootDir);
    const out = [];
    walkWorkspace(realRoot, realRoot, "", out);
    return out;
  });

  ipcMain.handle("codeclap:read-workspace-file", (_evt, rootDir, relPath) => {
    const full = assertContainedPath(rootDir, relPath);
    const st = fs.statSync(full);
    if (!st.isFile()) throw new Error("Not a regular file.");
    if (st.size > MAX_FILE_BYTES) {
      throw new Error(`File exceeds ${MAX_FILE_BYTES} bytes limit.`);
    }
    return {
      path: relPath,
      size: st.size,
      content: fs.readFileSync(full, "utf-8"),
    };
  });

  ipcMain.handle("codeclap:run-git-diff", async (_evt, rootDir, baseRef) => {
    const realRoot = fs.realpathSync(rootDir);
    const safeRef = baseRef && String(baseRef).trim() ? String(baseRef).trim() : "HEAD";
    if (!SAFE_GIT_REF_RE.test(safeRef)) {
      throw new Error("Invalid git reference.");
    }
    const args = safeRef === "HEAD" ? ["diff", "HEAD"] : ["diff", `${safeRef}...HEAD`];
    const { stdout } = await execFileAsync("git", args, {
      cwd: realRoot,
      maxBuffer: 4 * 1024 * 1024,
      timeout: 15000,
    });
    return {
      baseRef: safeRef,
      truncated: stdout.length > MAX_DIFF_CHARS,
      diff: stdout.slice(0, MAX_DIFF_CHARS),
    };
  });

  ipcMain.handle("codeclap:git-status", async (_evt, rootDir) => {
    const realRoot = fs.realpathSync(rootDir);
    const { stdout } = await execFileAsync("git", ["status", "--short", "-b"], {
      cwd: realRoot,
      maxBuffer: 512 * 1024,
      timeout: 10000,
    });
    return stdout.split(/\r?\n/).filter(Boolean).slice(0, 200);
  });

  ipcMain.handle("codeclap:install-pre-push-hook", async (_evt, rootDir) => {
    const engineDir = locateEngineDir();
    if (!engineDir) throw new Error("Bundled CodeClap scripts not found.");
    const hookScript = path.join(engineDir, "scripts", "install_git_hooks.sh");
    const realRoot = fs.realpathSync(rootDir);
    if (process.platform === "win32") {
      throw new Error("Automated shell hook install requires Git Bash on Windows.");
    }
    const { stdout } = await execFileAsync("bash", [hookScript], {
      cwd: realRoot,
      timeout: 15000,
    });
    return { ok: true, output: stdout.trim() };
  });

  ipcMain.handle("codeclap:store-token", (_evt, rawToken) => {
    if (!safeStorage.isEncryptionAvailable()) {
      return { stored: false, reason: "OS secure keyring unavailable." };
    }
    if (typeof rawToken !== "string" || !rawToken.trim()) {
      throw new Error("Empty session token.");
    }
    const encrypted = safeStorage.encryptString(rawToken.trim());
    fs.writeFileSync(TOKEN_STORE_FILE, encrypted, { mode: 0o600 });
    return { stored: true };
  });

  ipcMain.handle("codeclap:get-token", () => {
    if (!safeStorage.isEncryptionAvailable() || !fs.existsSync(TOKEN_STORE_FILE)) {
      return "";
    }
    try {
      const buf = fs.readFileSync(TOKEN_STORE_FILE);
      return safeStorage.decryptString(buf);
    } catch {
      return "";
    }
  });

  ipcMain.handle("codeclap:clear-token", () => {
    try {
      if (fs.existsSync(TOKEN_STORE_FILE)) fs.unlinkSync(TOKEN_STORE_FILE);
    } catch {
      // Ignore cleanup errors.
    }
    return { cleared: true };
  });

  ipcMain.handle("codeclap:engine-status", () => ({
    running: Boolean(engineProc && !engineProc.killed),
    pid: engineProc && !engineProc.killed ? engineProc.pid : null,
    url: "http://127.0.0.1:8080",
    engineDir: locateEngineDir(),
  }));

  ipcMain.handle("codeclap:start-local-engine", () => {
    if (engineProc && !engineProc.killed) {
      return { started: true, alreadyRunning: true, pid: engineProc.pid };
    }
    const engineDir = locateEngineDir();
    if (!engineDir) {
      return { started: false, error: "Local CodeClap engine files were not found." };
    }
    const pyBin = locatePythonBin(engineDir);
    engineProc = spawn(
      pyBin,
      ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8080"],
      {
        cwd: engineDir,
        env: {
          ...process.env,
          SUBSCRIPTION_ENFORCEMENT_ENABLED: "true",
        },
        stdio: "ignore",
      }
    );
    engineProc.on("exit", () => {
      engineProc = null;
    });
    return { started: true, pid: engineProc.pid, url: "http://127.0.0.1:8080" };
  });

  ipcMain.handle("codeclap:stop-local-engine", () => {
    stopLocalEngine();
    return { stopped: true };
  });

  ipcMain.handle("codeclap:validate-server-url", (_evt, rawUrl) => ({
    valid: isAllowedServerUrl(rawUrl),
  }));

  ipcMain.handle("codeclap:open-external", async (_evt, rawUrl) => {
    if (!isAllowedServerUrl(rawUrl)) return false;
    await shell.openExternal(String(rawUrl));
    return true;
  });

  ipcMain.handle("codeclap:window-action", (_evt, action) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (action === "minimize") mainWindow.minimize();
    else if (action === "maximize") {
      if (mainWindow.isMaximized()) mainWindow.unmaximize();
      else mainWindow.maximize();
    } else if (action === "close") mainWindow.close();
  });
}

function createWindow() {
  const isMac = process.platform === "darwin";
  mainWindow = new BrowserWindow({
    width: 1460,
    height: 920,
    minWidth: 1080,
    minHeight: 680,
    backgroundColor: "#070b12",
    title: "CodeClap Studio",
    titleBarStyle: isMac ? "hiddenInset" : "hidden",
    trafficLightPosition: isMac ? { x: 16, y: 15 } : undefined,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("https://")) {
      shell.openExternal(url).catch(() => {});
    }
    return { action: "deny" };
  });

  mainWindow.webContents.on("will-navigate", (event, targetUrl) => {
    if (!targetUrl.startsWith("file://") && !targetUrl.startsWith("http://127.0.0.1:5175")) {
      event.preventDefault();
    }
  });

  const devUrl = process.env.CODECLAP_DESKTOP_DEV_URL;
  if (devUrl && devUrl.startsWith("http://127.0.0.1:")) {
    mainWindow.loadURL(devUrl);
  } else {
    const packagedRenderer = path.join(__dirname, "..", "renderer", "index.html");
    const repoRenderer = path.resolve(__dirname, "../../../services/desktop_ui/static/index.html");
    mainWindow.loadFile(fs.existsSync(packagedRenderer) ? packagedRenderer : repoRenderer);
  }
}

app.whenReady().then(() => {
  registerSecurityHeaders();
  registerIpcHandlers();
  buildAppMenu();
  createWindow();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("before-quit", () => {
  stopLocalEngine();
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
