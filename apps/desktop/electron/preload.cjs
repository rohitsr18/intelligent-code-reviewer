"use strict";

const { contextBridge, ipcRenderer } = require("electron");

const ALLOWED_MENU_COMMANDS = new Set([
  "settings",
  "open-workspace",
  "run-review",
  "command-palette",
  "toggle-inspector",
  "toggle-theme",
  "sign-out",
]);

contextBridge.exposeInMainWorld("codeclapDesktop", {
  getAppInfo: () => ipcRenderer.invoke("codeclap:get-app-info"),
  selectWorkspace: () => ipcRenderer.invoke("codeclap:select-workspace"),
  listWorkspaceFiles: (rootDir) => ipcRenderer.invoke("codeclap:list-workspace-files", rootDir),
  readWorkspaceFile: (rootDir, relPath) =>
    ipcRenderer.invoke("codeclap:read-workspace-file", rootDir, relPath),
  runGitDiff: (rootDir, baseRef) => ipcRenderer.invoke("codeclap:run-git-diff", rootDir, baseRef),
  gitStatus: (rootDir) => ipcRenderer.invoke("codeclap:git-status", rootDir),
  installPrePushHook: (rootDir) => ipcRenderer.invoke("codeclap:install-pre-push-hook", rootDir),
  storeToken: (token) => ipcRenderer.invoke("codeclap:store-token", token),
  getToken: () => ipcRenderer.invoke("codeclap:get-token"),
  clearToken: () => ipcRenderer.invoke("codeclap:clear-token"),
  getEngineStatus: () => ipcRenderer.invoke("codeclap:engine-status"),
  startLocalEngine: () => ipcRenderer.invoke("codeclap:start-local-engine"),
  stopLocalEngine: () => ipcRenderer.invoke("codeclap:stop-local-engine"),
  validateServerUrl: (url) => ipcRenderer.invoke("codeclap:validate-server-url", url),
  openExternal: (url) => ipcRenderer.invoke("codeclap:open-external", url),
  windowAction: (action) => ipcRenderer.invoke("codeclap:window-action", action),
  onMenuCommand: (handler) => {
    if (typeof handler !== "function") return () => {};
    const listener = (_evt, cmd) => {
      if (ALLOWED_MENU_COMMANDS.has(cmd)) handler(cmd);
    };
    ipcRenderer.on("codeclap:menu-command", listener);
    return () => ipcRenderer.removeListener("codeclap:menu-command", listener);
  },
});
