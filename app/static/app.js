/* CodeClap — Production Client Controller (CSP strict, XSS-safe DOM rendering) */
"use strict";

const MAX_UPLOAD_BYTES = 500000;
const MAX_CSV_UPLOAD_BYTES = 1048576;
const AUTO_DETECT_DEBOUNCE_MS = 750;
const AUTO_DETECT_MAX_CHARS = 16384;
const REVIEW_TIMEOUT_MS = 90000;
const HISTORY_PAGE_SIZE = 20;
const VALID_TABS = ["studio", "history", "growth", "rules"];

const SAMPLES = {
  secrets: {
    lang: "python",
    filename: "auth_service.py",
    context: "Review authentication helper for credential exposure",
    code: [
      "def connect_service():",
      '    api_token = "ghp_000000000000000000000000000000000000"',
      '    db_password = "DEMO_PASSWORD_NOT_REAL_123!"',
      "    return api_token, db_password",
    ].join("\n"),
  },
  perf: {
    lang: "python",
    filename: "data_processing.py",
    context: "Optimize record iteration and error handling",
    code: [
      "def process_records(items):",
      "    results = []",
      "    for i in range(len(items)):",
      "        try:",
      "            results.append(items[i])",
      "        except Exception:",
      "            pass",
      "    return results",
    ].join("\n"),
  },
  multidiff: {
    lang: "auto",
    filename: "pull_request.diff",
    context: "Update service logic and documentation",
    code: [
      "diff --git a/package-lock.json b/package-lock.json",
      "--- a/package-lock.json",
      "+++ b/package-lock.json",
      "@@ -1,2 +1,2 @@",
      '-"version": "1.0.0"',
      '+"version": "1.0.1"',
      "diff --git a/docs/README.md b/docs/README.md",
      "--- a/docs/README.md",
      "+++ b/docs/README.md",
      "@@ -1,1 +1,2 @@",
      "+# Architecture Guide",
      "diff --git a/src/service.py b/src/service.py",
      "--- a/src/service.py",
      "+++ b/src/service.py",
      "@@ -10,1 +10,5 @@",
      "+def process(items):",
      "+    for i in range(len(items)):",
      "+        print(items[i])",
      "+    return items",
    ].join("\n"),
  },
  clean: {
    lang: "python",
    filename: "calculator.py",
    context: "Add input-validated discount calculator",
    code: [
      "def calculate_discount(price: float, discount_percent: float) -> float:",
      '    """Calculates discounted price with strict input validation."""',
      "    if not 0.0 <= discount_percent <= 100.0:",
      '        raise ValueError("Discount must be between 0 and 100 percent.")',
      "    if price < 0.0:",
      '        raise ValueError("Price cannot be negative.")',
      "    return round(price * (1.0 - (discount_percent / 100.0)), 2)",
    ].join("\n"),
  },
};

const EXT_TO_LANG = {
  ".py": "python",
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".go": "go",
  ".java": "java",
  ".rs": "rust",
  ".cpp": "cpp",
  ".cc": "cpp",
  ".c": "c",
  ".h": "c",
  ".hpp": "cpp",
  ".cs": "csharp",
  ".rb": "ruby",
  ".php": "php",
  ".sql": "sql",
  ".html": "html",
  ".htm": "html",
  ".css": "css",
  ".yaml": "yaml",
  ".yml": "yaml",
  ".json": "json",
  ".toml": "toml",
  ".ini": "ini",
  ".cfg": "ini",
  ".sh": "bash",
  ".bash": "bash",
  ".zsh": "bash",
  ".kt": "kotlin",
  ".swift": "swift",
  ".md": "markdown",
  ".txt": "text",
};

const state = {
  currentReviewId: null,
  currentReviewData: null,
  currentUser: null,
  selectedRating: 0,
  userManuallySelectedLanguage: false,
  autoDetectTimer: null,
  filePillTimer: null,
  announceTimer: null,
  historyFilterTimer: null,
  activeAbortController: null,
  autoDetectController: null,
  historyController: null,
  autoDetectSeq: 0,
  fileReadSeq: 0,
  feedbackSeq: 0,
  historySeq: 0,
  historyOpenSeq: 0,
  historyOffset: 0,
  historyTotal: 0,
  growthSeq: 0,
  rulesSeq: 0,
  canUploadRules: false,
  userCsrfToken: "",
  dragDepth: 0,
};

function showSubscriptionGateBanner(message, { ctaText = "Subscribe", ctaHref = "/site#pricing", severity = "warn" } = {}) {
  const banner = $("subscription-gate-banner");
  const textEl = $("subscription-gate-text");
  const ctaEl = $("subscription-gate-cta");
  if (!banner || !textEl || !ctaEl || !message) return;
  textEl.textContent = message;
  ctaEl.textContent = ctaText;
  ctaEl.href = ctaHref;
  banner.className = severity === "error" ? "alert alert-danger" : "alert alert-warn";
  banner.classList.remove("hidden");
}

function handleGateErrorDetail(statusCode, detail) {
  if (!detail || typeof detail !== "object") return "";
  const code = detail.code || "";
  const msg = detail.message || "";
  if (statusCode === 401 && code === "SIGN_IN_REQUIRED") {
    showSubscriptionGateBanner(msg || "Please sign in with your subscribed CodeClap account.", {
      ctaText: "Sign In",
      ctaHref: detail.sign_in_url || "/site?auth=signin",
      severity: "warn",
    });
    return msg;
  }
  if (statusCode === 402) {
    showSubscriptionGateBanner(
      msg || "Your CodeClap subscription has ended. Subscribe again to continue.",
      {
        ctaText: code === "SUBSCRIPTION_EXPIRED" ? "Subscribe Again" : "View Plans",
        ctaHref: detail.subscribe_url || "/site#pricing",
        severity: code === "SUBSCRIPTION_EXPIRED" ? "error" : "warn",
      }
    );
    return msg;
  }
  return msg;
}

async function checkCustomerEntitlement() {
  try {
    const res = await fetch("/api/v1/public/auth/me");
    if (res.status === 401) {
      return;
    }
    if (!res.ok) return;
    const data = await res.json().catch(() => ({}));
    if (data && data.csrf_token) state.userCsrfToken = data.csrf_token;
    const ent = data && data.entitlement;
    if (ent && ent.notification_message) {
      showSubscriptionGateBanner(ent.notification_message, {
        ctaText: ent.subscription_ended
          ? "Subscribe Again"
          : ent.has_active_subscription
            ? "Manage Plan"
            : "Subscribe",
        ctaHref: ent.has_active_subscription ? "/site#account" : "/site#pricing",
        severity: ent.notification_severity === "error" ? "error" : "warn",
      });
    }
  } catch {
    // stay non-blocking during local health checks
  }
}

function $(id) {
  return document.getElementById(id);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearNode(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function announce(message) {
  const live = $("review-status-live");
  if (!live) return;
  clearTimeout(state.announceTimer);
  live.textContent = "";
  state.announceTimer = setTimeout(() => {
    live.textContent = String(message || "");
  }, 15);
}

function isSafeHttpUrl(raw) {
  if (!raw || typeof raw !== "string") return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function showBanner(containerId, kind, message) {
  const box = $(containerId);
  if (!box) return;
  box.className = `alert alert-${kind}`;
  box.textContent = message;
  box.classList.remove("hidden");
}

function hideBanner(containerId) {
  const box = $(containerId);
  if (!box) return;
  box.classList.add("hidden");
  box.textContent = "";
}

function basename(path) {
  const normalized = String(path || "").replace(/\\/g, "/");
  const idx = normalized.lastIndexOf("/");
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

/* Load Multi-Provider Model Catalog (Gemini, GPT, Claude) */
async function loadReviewModels() {
  const select = $("review-model");
  const note = $("model-provider-note");
  if (!select) return;
  try {
    const res = await fetch("/api/v1/review/models");
    if (!res.ok) return;
    const catalog = await res.json();
    if (!catalog || !Array.isArray(catalog.models) || catalog.models.length === 0) return;

    const providerLabels = {
      gemini: "Google Gemini (Vertex AI)",
      openai: "OpenAI GPT",
      anthropic: "Anthropic Claude",
    };
    const grouped = new Map();
    for (const m of catalog.models) {
      if (!grouped.has(m.provider)) grouped.set(m.provider, []);
      grouped.get(m.provider).push(m);
    }

    while (select.firstChild) select.removeChild(select.firstChild);
    for (const [provider, models] of grouped.entries()) {
      const og = document.createElement("optgroup");
      og.label = providerLabels[provider] || provider;
      for (const m of models) {
        const opt = document.createElement("option");
        opt.value = m.id;
        const suffix = m.is_default
          ? " — Default Best"
          : m.is_provider_best
          ? " — Best"
          : "";
        const availSuffix = m.available ? "" : " (Unconfigured)";
        opt.textContent = `${m.display_name}${suffix}${availSuffix}`;
        opt.title = m.available
          ? m.description || m.display_name
          : m.unavailable_reason || "Provider not configured";
        opt.disabled = !m.available;
        if (m.id === catalog.default_model) opt.selected = true;
        og.appendChild(opt);
      }
      select.appendChild(og);
    }

    if (note && catalog.providers) {
      const enabledCount = Object.values(catalog.providers).filter(Boolean).length;
      note.textContent = `${enabledCount}/3 providers live`;
      note.classList.remove("hidden");
    }
  } catch {
    // Keep built-in static option list if catalog endpoint is temporarily unreachable
  }
}

/* Session Identity & Role Gating (fail-closed) */
function setRulesUploadEnabled(canUpload) {
  state.canUploadRules = Boolean(canUpload);
  const csvInput = $("rules-csv-input");
  const uploadBtn = $("upload-rules-btn");
  const pmNote = $("postmortem-note-input");
  const pmSvc = $("postmortem-service-input");
  const pmBtn = $("save-postmortem-btn");
  const roleNote = $("rules-role-note");
  if (csvInput) csvInput.disabled = !state.canUploadRules;
  if (uploadBtn) uploadBtn.disabled = !state.canUploadRules;
  if (pmNote) pmNote.disabled = !state.canUploadRules;
  if (pmSvc) pmSvc.disabled = !state.canUploadRules;
  if (pmBtn) pmBtn.disabled = !state.canUploadRules;
  if (roleNote) roleNote.classList.toggle("hidden", state.canUploadRules);
}

async function loadCurrentSession() {
  setRulesUploadEnabled(false);
  try {
    const res = await fetch("/api/v1/sessions/me");
    if (!res.ok) return;
    const user = await res.json();
    state.currentUser = user;
    const badge = $("user-identity-badge");
    if (badge && user && user.email) {
      badge.textContent = `${user.email} (${user.role || "engineer"})`;
      badge.classList.remove("hidden");
    }
    const role = String((user && user.role) || "engineer").toLowerCase();
    setRulesUploadEnabled(role === "reviewer" || role === "admin");
  } catch {
    setRulesUploadEnabled(false);
  }
}

/* Tab Navigation with WAI-ARIA APG roving tabindex + URL hash sync */
function switchTab(tabId, { focusTab = false, updateHash = true } = {}) {
  const target = VALID_TABS.includes(tabId) ? tabId : "studio";
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === target;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.setAttribute("tabindex", active ? "0" : "-1");
    if (active && focusTab) btn.focus();
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `panel-${target}`);
  });
  if (updateHash && window.location.hash !== `#${target}`) {
    window.history.replaceState(null, "", `#${target}`);
  }
  if (target === "history") loadHistory();
  if (target === "growth") loadGrowth();
  if (target === "rules") loadRules();
}

function onTabKeydown(e) {
  const tabs = Array.from(document.querySelectorAll(".tab-btn"));
  const idx = tabs.indexOf(e.currentTarget);
  if (idx < 0) return;
  let nextIdx = idx;
  if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
  else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
  else if (e.key === "Home") nextIdx = 0;
  else if (e.key === "End") nextIdx = tabs.length - 1;
  else return;
  e.preventDefault();
  switchTab(tabs[nextIdx].dataset.tab, { focusTab: true });
}

/* Health Check — verifies ready status strictly */
async function checkHealth() {
  const pill = $("system-status-pill");
  const label = $("system-status-text");
  const versionBadge = $("app-version-badge");
  try {
    const res = await fetch("/health/ready");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (!data || data.status !== "ready") {
      pill.classList.remove("is-online");
      pill.classList.add("is-offline");
      label.textContent = data && data.status ? String(data.status) : "Degraded";
      return;
    }
    pill.classList.remove("is-offline");
    pill.classList.add("is-online");
    label.textContent = "Online";
    if (data.version && versionBadge) {
      const ver = String(data.version).trim();
      versionBadge.textContent = ver.startsWith("v") ? ver : `v${ver}`;
    }
  } catch {
    pill.classList.remove("is-online");
    pill.classList.add("is-offline");
    label.textContent = "Offline";
  }
}

/* Editor helpers */
function updateLineCounter() {
  const text = $("code-input").value;
  const lines = text ? text.split("\n").length : 0;
  $("line-counter").textContent = `${lines} ${lines === 1 ? "line" : "lines"}`;
}

function loadSample(key) {
  const sample = SAMPLES[key];
  if (!sample) return;
  hideBanner("studio-error-banner");
  $("code-language").value = sample.lang;
  $("code-filename").value = sample.filename;
  $("code-context").value = sample.context;
  $("code-input").value = sample.code;
  updateLineCounter();
  state.userManuallySelectedLanguage = sample.lang !== "auto";
  if (sample.lang === "auto") triggerAutoDetect();
  else $("auto-detect-badge").classList.add("hidden");
}

function clearEditor() {
  clearTimeout(state.autoDetectTimer);
  clearTimeout(state.filePillTimer);
  if (state.autoDetectController) state.autoDetectController.abort();
  state.autoDetectSeq += 1;
  state.fileReadSeq += 1;
  state.userManuallySelectedLanguage = false;
  $("code-language").value = "auto";
  $("code-input").value = "";
  $("code-filename").value = "";
  $("code-context").value = "";
  $("auto-detect-badge").classList.add("hidden");
  $("file-loaded-pill").classList.add("hidden");
  hideBanner("studio-error-banner");
  updateLineCounter();
}

function applyLanguageFromFilename(filename) {
  if (state.userManuallySelectedLanguage) return;
  const base = basename(filename).toLowerCase();
  let matched = null;
  if (base === "dockerfile" || base.startsWith("dockerfile.")) {
    matched = "dockerfile";
  } else {
    for (const [ext, lang] of Object.entries(EXT_TO_LANG)) {
      if (base.endsWith(ext)) {
        matched = lang;
        break;
      }
    }
  }
  if (matched) $("code-language").value = matched;
}

function showFileLoadedStatus(filename, lineCount) {
  const pill = $("file-loaded-pill");
  if (!pill) return;
  clearTimeout(state.filePillTimer);
  pill.textContent = `Loaded ${filename} (${lineCount}L)`;
  pill.classList.remove("hidden");
  state.filePillTimer = setTimeout(() => {
    pill.classList.add("hidden");
  }, 4000);
}

function loadCodeFromFile(file) {
  if (!file) return;
  hideBanner("studio-error-banner");
  if (file.size > MAX_UPLOAD_BYTES) {
    showBanner(
      "studio-error-banner",
      "danger",
      `File '${file.name}' (${file.size.toLocaleString()} bytes) exceeds the ${MAX_UPLOAD_BYTES.toLocaleString()}-byte limit.`
    );
    return;
  }
  const seq = ++state.fileReadSeq;
  const reader = new FileReader();
  reader.onload = (e) => {
    if (seq !== state.fileReadSeq) return;
    const content = typeof e.target.result === "string" ? e.target.result : "";
    if (content.includes("\u0000")) {
      showBanner(
        "studio-error-banner",
        "danger",
        `File '${file.name}' appears to be binary and cannot be reviewed as source code.`
      );
      return;
    }
    state.userManuallySelectedLanguage = false;
    $("code-language").value = "auto";
    $("code-filename").value = file.name;
    $("code-input").value = content;
    updateLineCounter();
    applyLanguageFromFilename(file.name);
    scheduleAutoDetect();
    showFileLoadedStatus(file.name, content ? content.split("\n").length : 0);
  };
  reader.onerror = () => {
    if (seq !== state.fileReadSeq) return;
    showBanner("studio-error-banner", "danger", "Could not read the selected local file.");
  };
  reader.readAsText(file);
}

function onLanguageManualChange() {
  const select = $("code-language");
  if (select.value === "auto") {
    state.userManuallySelectedLanguage = false;
    triggerAutoDetect();
  } else {
    state.userManuallySelectedLanguage = true;
    $("auto-detect-badge").classList.add("hidden");
  }
}

function scheduleAutoDetect() {
  clearTimeout(state.autoDetectTimer);
  state.autoDetectTimer = setTimeout(triggerAutoDetect, AUTO_DETECT_DEBOUNCE_MS);
}

async function triggerAutoDetect() {
  if (state.userManuallySelectedLanguage) return;
  const code = $("code-input").value;
  const filename = $("code-filename").value;
  const badge = $("auto-detect-badge");
  if (!code.trim() && !filename.trim()) {
    badge.classList.add("hidden");
    return;
  }
  if (state.autoDetectController) state.autoDetectController.abort();
  const controller = new AbortController();
  state.autoDetectController = controller;
  const seq = ++state.autoDetectSeq;
  const sampleCode = code ? code.slice(0, AUTO_DETECT_MAX_CHARS) : " ";
  try {
    const res = await fetch("/api/v1/review/detect-language", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({ code: sampleCode, filename: filename || null }),
    });
    if (seq !== state.autoDetectSeq || !res.ok) return;
    const data = await res.json();
    if (seq !== state.autoDetectSeq) return;
    badge.classList.remove("hidden");
    if (data.is_ambiguous) {
      badge.textContent = "Ambiguous — select language";
      badge.title = "Detection confidence is low; please choose a language manually.";
    } else {
      const pct = Math.round((Number(data.confidence) || 0) * 100);
      badge.textContent = `Auto: ${data.detected_language} (${pct}%)`;
      badge.title = `Detected via ${data.detected_by}`;
    }
  } catch (err) {
    if (err && err.name === "AbortError") return;
    if (seq === state.autoDetectSeq) badge.classList.add("hidden");
  }
}

/* Review Submission with AbortController timeout, cancel & double-submit guard */
function cancelReview() {
  if (state.activeAbortController) {
    state.activeAbortController.abort();
  }
}

async function submitReview() {
  if (state.activeAbortController || $("submit-btn").disabled) return;
  hideBanner("studio-error-banner");
  const rawCode = $("code-input").value;
  if (!rawCode.trim()) {
    showBanner("studio-error-banner", "warn", "Enter or upload source code or a git diff to review.");
    $("code-input").focus();
    return;
  }
  // Preserve leading indentation on line 1 (critical for Python snippets and unified diffs)
  const code = rawCode;

  const language = $("code-language").value;
  const filename = $("code-filename").value.trim() || null;
  const context = $("code-context").value.trim() || null;
  const minSeverity = $("min-severity").value;
  const modelSelect = $("review-model");
  const selectedModel = modelSelect && modelSelect.value ? modelSelect.value : null;
  const modelInversion = Boolean($("model-inversion-toggle") && $("model-inversion-toggle").checked);
  const authorModel = $("author-model-select") ? $("author-model-select").value : "auto";
  const quietMode = $("quiet-mode-toggle") ? Boolean($("quiet-mode-toggle").checked) : true;
  const compressContext = Boolean($("compress-context-toggle") && $("compress-context-toggle").checked);
  const tier1Only = Boolean($("tier1-only-toggle") && $("tier1-only-toggle").checked);

  const submitBtn = $("submit-btn");
  const cancelBtn = $("cancel-btn");
  submitBtn.disabled = true;
  submitBtn.textContent = "Analyzing...";
  cancelBtn.classList.remove("hidden");
  announce("Review started.");

  const controller = new AbortController();
  state.activeAbortController = controller;
  const timer = setTimeout(() => controller.abort(), REVIEW_TIMEOUT_MS);

  try {
    const reqHeaders = { "Content-Type": "application/json" };
    if (state.userCsrfToken) reqHeaders["X-User-CSRF"] = state.userCsrfToken;
    const res = await fetch("/api/v1/review/submit", {
      method: "POST",
      headers: reqHeaders,
      signal: controller.signal,
      body: JSON.stringify({
        code,
        language,
        filename,
        context,
        min_severity: minSeverity,
        model: selectedModel,
        model_inversion: modelInversion,
        author_model: authorModel === "auto" ? null : authorModel,
        quiet_mode: quietMode,
        evidence_gate: quietMode,
        compress_context: compressContext,
        tier1_only: tier1Only,
        repo_name: "workbench",
      }),
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      const gateMsg = handleGateErrorDetail(res.status, errData.detail);
      const msg = gateMsg || errData.detail || errData.message || `Server returned HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }

    const data = await res.json();
    state.currentReviewId = data.review_id;
    state.currentReviewData = data;
    renderReview(data);
    const scoreHeading = $("score-value");
    if (scoreHeading && typeof scoreHeading.focus === "function") {
      scoreHeading.setAttribute("tabindex", "-1");
      scoreHeading.focus();
    }
    announce(`Review complete. Score ${(data.analysis && data.analysis.overall_score) ?? 0} out of 100.`);
  } catch (err) {
    if (err && err.name === "AbortError") {
      showBanner("studio-error-banner", "warn", "Review request was cancelled or timed out.");
      announce("Review request cancelled.");
    } else {
      showBanner("studio-error-banner", "danger", `Review failed: ${err.message || err}`);
      announce("Review request failed.");
    }
  } finally {
    clearTimeout(timer);
    state.activeAbortController = null;
    submitBtn.disabled = false;
    submitBtn.textContent = "Run Review";
    cancelBtn.classList.add("hidden");
  }
}

/* Safe Clipboard Copy with screen reader announcement */
function copyText(text, btn) {
  if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent || "Copy";
  const orig = btn.dataset.origLabel;
  const markDone = (ok) => {
    btn.textContent = ok ? "Copied" : "Copy failed";
    announce(ok ? "Suggested fix copied to clipboard." : "Failed to copy suggested fix.");
    clearTimeout(btn._copyResetTimer);
    btn._copyResetTimer = setTimeout(() => { btn.textContent = orig; }, 1600);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => markDone(true)).catch(() => {
      markDone(legacyCopy(text));
    });
  } else {
    markDone(legacyCopy(text));
  }
}

function legacyCopy(text) {
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

/* Export Current Review Report */
function downloadBlob(content, mimeType, filename) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Delay revokeObjectURL so Safari finishes reading the blob stream before invalidation
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeMdLine(value) {
  return String(value ?? "").replace(/[\r\n]+/g, " ").trim();
}

function dynamicCodeFence(text) {
  const matches = String(text ?? "").match(/`+/g);
  const maxRun = matches ? Math.max(...matches.map((m) => m.length)) : 0;
  return "`".repeat(Math.max(3, maxRun + 1));
}

function exportReportJson() {
  if (!state.currentReviewData) return;
  downloadBlob(
    JSON.stringify(state.currentReviewData, null, 2),
    "application/json",
    `codeclap-${state.currentReviewId || "report"}.json`
  );
  announce("JSON report downloaded.");
}

function exportReportMarkdown() {
  const data = state.currentReviewData;
  if (!data) return;
  const a = data.analysis || {};
  const lines = [
    "# CodeClap Review Report",
    "",
    `- **Review ID:** ${escapeMdLine(data.review_id || "n/a")}`,
    `- **Filename:** ${escapeMdLine(data.filename || "snippet")}`,
    `- **Language:** ${escapeMdLine(data.language || "unknown")}`,
    `- **Score:** ${Number.isFinite(a.overall_score) ? a.overall_score : 0}/100`,
    `- **Verdict:** ${escapeMdLine(a.verdict || "UNKNOWN")}`,
    `- **Engine:** ${escapeMdLine(a.model_used || "unknown")}`,
    "",
    "## Summary",
    escapeMdLine(a.summary || "No summary available."),
    "",
    `## Findings (${(a.findings || []).length})`,
    "",
  ];
  (a.findings || []).forEach((f) => {
    const loc = f.line_start ? ` (Line ${f.line_start})` : "";
    lines.push(`### [${escapeMdLine(String(f.severity || "info").toUpperCase())}] ${escapeMdLine(f.title || "Finding")}${loc}`);
    lines.push(String(f.description || "").replace(/```/g, "'''"));
    if (f.suggested_fix) {
      const fence = dynamicCodeFence(f.suggested_fix);
      lines.push("", `${fence}text`, String(f.suggested_fix), fence);
    }
    lines.push("");
  });
  downloadBlob(
    lines.join("\n"),
    "text/markdown;charset=utf-8",
    `codeclap-${state.currentReviewId || "report"}.md`
  );
  announce("Markdown report downloaded.");
}

/* Render Review Result (strictly DOM APIs — zero innerHTML) */
function renderReview(data, { fromHistory = false } = {}) {
  $("empty-state").classList.add("hidden");
  $("review-output").classList.remove("hidden");

  const analysis = data.analysis || {};
  const rawScore = Number.isFinite(analysis.overall_score) ? analysis.overall_score : 0;
  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  $("score-value").textContent = String(score);

  const arc = $("score-ring-stroke");
  arc.style.strokeDashoffset = String(100 - score);
  const verdict = String(analysis.verdict || "").toUpperCase();
  const verdictPill = $("verdict-pill");

  arc.classList.remove("is-ok", "is-warn", "is-danger");
  verdictPill.classList.remove("is-ok", "is-warn", "is-danger");
  if (verdict === "REQUEST_CHANGES") {
    arc.classList.add("is-danger");
    verdictPill.classList.add("is-danger");
    verdictPill.textContent = "Changes Requested";
  } else if (verdict === "COMMENT") {
    arc.classList.add("is-warn");
    verdictPill.classList.add("is-warn");
    verdictPill.textContent = "Comment / Discuss";
  } else if (verdict === "APPROVE") {
    arc.classList.add("is-ok");
    verdictPill.classList.add("is-ok");
    verdictPill.textContent = "Approved (Human Review Required)";
  } else {
    arc.classList.add("is-warn");
    verdictPill.classList.add("is-warn");
    verdictPill.textContent = "Needs Human Review";
  }

  $("summary-headline").textContent = analysis.summary || "Review completed.";
  $("meta-latency").textContent = `${analysis.evaluation_latency_ms || 0} ms`;
  $("meta-speedup").textContent = `${analysis.parallel_speedup_factor || 1.0}x`;
  $("meta-engine").textContent = analysis.model_used || "unknown";
  $("viewed-review-meta").textContent = fromHistory
    ? `Viewing historical review (${data.filename || "snippet"})`
    : `Review ID: ${data.review_id || "local"}`;

  // Security, Truncation, Supply-Chain & Fallback Alerts
  const statusAlerts = $("alerts-container");
  clearNode(statusAlerts);

  if (data.is_safe_prompt === false || (Number(data.risk_score) || 0) >= 0.7) {
    const flags = Array.isArray(data.flags) && data.flags.length ? ` (${data.flags.join(", ")})` : "";
    const blocked = analysis.model_used === "prompt-guard-blocked";
    statusAlerts.appendChild(
      el(
        "div",
        "alert alert-danger",
        blocked
          ? `Prompt-Injection Guard Blocked AI Review${flags}. Only deterministic static checks executed.`
          : `Prompt-Injection Warning (risk ${data.risk_score})${flags}. Verify findings carefully.`
      )
    );
  }

  if (analysis.is_truncated && analysis.truncation_warning) {
    statusAlerts.appendChild(el("div", "alert alert-warn", `Partial Recovery: ${analysis.truncation_warning}`));
  }
  if (analysis.is_fallback) {
    statusAlerts.appendChild(el("div", "alert alert-warn", "Fallback Mode: Upstream AI unavailable; deterministic local heuristics were used."));
  }

  if ((data.redactions_count || 0) > 0) {
    const types = Array.from(new Set((data.redactions || []).map((r) => String(r.secret_type || "SECRET")))).join(", ");
    const msg = types
      ? `Pre-LLM DLP masked ${data.redactions_count} pattern match(es) (${types}) before model calls. Review locally and rotate exposed credentials.`
      : `Pre-LLM DLP masked ${data.redactions_count} pattern match(es) before model calls. Review locally and rotate exposed credentials.`;
    statusAlerts.appendChild(el("div", "alert alert-danger", msg));
  } else {
    statusAlerts.appendChild(
      el("div", "alert alert-ok", "Pre-LLM pattern check found no matching secrets or PII. Verify before submitting regulated data.")
    );
  }

  const pruning = data.pruning_summary;
  if (pruning && pruning.pruned_files_count > 0) {
    statusAlerts.appendChild(
      el(
        "div",
        "alert alert-info",
        `Diff Pruner excluded ${pruning.pruned_files_count} generated/lockfile/asset file(s) (${pruning.reduction_percentage}% smaller, ~${(pruning.tokens_saved_estimate || 0).toLocaleString()} tokens saved).`
      )
    );
  }
  if (pruning && Array.isArray(pruning.supply_chain_warnings) && pruning.supply_chain_warnings.length > 0) {
    statusAlerts.appendChild(
      el(
        "div",
        "alert alert-danger",
        `Lockfile Supply-Chain Alert: ${pruning.supply_chain_warnings.join(" | ")}`
      )
    );
  }

  if (typeof data.sanitized_code === "string" && data.sanitized_code.length > 0 && (fromHistory || (data.redactions_count || 0) > 0)) {
    const details = el("details", "triage-card");
    const summaryEl = el("summary", "", "Inspect Redacted Payload Sent to Review Engine");
    summaryEl.style.cursor = "pointer";
    summaryEl.style.fontWeight = "600";
    details.appendChild(summaryEl);
    details.appendChild(el("pre", "code-block", data.sanitized_code));
    statusAlerts.appendChild(details);
  }

  if (data.model_inversion_info && data.model_inversion_info.reason) {
    statusAlerts.appendChild(
      el(
        "div",
        data.model_inversion_info.inverted ? "alert alert-ok" : "alert alert-info",
        `Model Inversion: ${data.model_inversion_info.reason}`
      )
    );
  }
  if (data.packet_summary && (data.packet_summary.reduction_pct > 0 || data.packet_summary.tier1_skipped_llm)) {
    const pktMsg = data.packet_summary.tier1_skipped_llm
      ? `Tier-1 Deterministic Gate: ${data.packet_summary.skip_reason || "LLM skipped (0 tokens)."}`
      : `Compressed Review Packet: ${data.packet_summary.reduction_pct}% smaller (~${data.packet_summary.estimated_tokens_saved || 0} tokens saved).`;
    statusAlerts.appendChild(el("div", "alert alert-info", pktMsg));
  }
  if (Array.isArray(data.resolved_findings) && data.resolved_findings.length > 0) {
    statusAlerts.appendChild(
      el("div", "alert alert-ok", `Auto-Resolve: ${data.resolved_findings.length} previous finding(s) resolved.`)
    );
  }

  // Analyzer Summary Chips (honest when summary is null or all files pruned)
  const chips = $("analyzer-chips");
  clearNode(chips);
  const allPruned = Boolean(pruning && pruning.pruned_files_count > 0 && pruning.reviewed_files_count === 0);
  const chipSpecs = [
    ["SAST", data.sast_summary ? `${data.sast_summary.total_findings} finding(s)` : allPruned ? "N/A" : "No findings"],
    ["Deps", data.dependency_audit ? `${data.dependency_audit.vulnerable_packages_count} vuln / ${data.dependency_audit.license_violations_count} lic` : "N/A"],
    ["Tests", data.test_audit_summary ? `${(data.test_audit_summary.findings || []).length} note(s)` : "N/A"],
    ["Intent", data.intent_audit_summary ? `Score ${data.intent_audit_summary.intent_alignment_score}` : "N/A"],
    ["Drift", data.contract_drift_summary ? `${data.contract_drift_summary.breaking_changes_count} breaking` : "N/A"],
    ["Arch", data.architecture_lint_summary ? `Score ${data.architecture_lint_summary.overall_arch_score}` : "N/A"],
    ["Slop", data.slop_summary ? `Score ${data.slop_summary.slop_score}` : "N/A"],
    ["Blast", data.blast_radius_summary ? `${data.blast_radius_summary.risk_level} (${data.blast_radius_summary.routing_recommendation})` : "N/A"],
    ["MCP", data.mcp_security_summary ? (data.mcp_security_summary.is_safe ? "Safe" : `${data.mcp_security_summary.total_findings} risk(s)`) : "N/A"],
    ["Evidence", data.evidence_gate_summary ? `${data.evidence_gate_summary.suppressed_speculative_count} quieted` : "N/A"],
  ];
  chipSpecs.forEach(([label, val]) => {
    chips.appendChild(el("span", "badge", `${label}: ${val}`));
  });

  // Executive Triage Panel
  const triagePanel = $("executive-triage-panel");
  const keyRisks = analysis.key_risks || [];
  const quickWins = analysis.quick_wins || [];
  if (analysis.verdict_rationale || analysis.effort_estimate || keyRisks.length || quickWins.length) {
    triagePanel.classList.remove("hidden");
    $("verdict-rationale-box").textContent = analysis.verdict_rationale ? `Rationale: ${analysis.verdict_rationale}` : "";
    const effort = $("triage-effort-badge");
    if (analysis.effort_estimate) {
      effort.textContent = `Est. effort: ${analysis.effort_estimate}`;
      effort.classList.remove("hidden");
    } else {
      effort.classList.add("hidden");
    }
    const risksList = $("key-risks-list");
    clearNode(risksList);
    keyRisks.forEach((r) => risksList.appendChild(el("li", "", r)));
    $("key-risks-box").classList.toggle("hidden", keyRisks.length === 0);

    const winsList = $("quick-wins-list");
    clearNode(winsList);
    quickWins.forEach((w) => winsList.appendChild(el("li", "", w)));
    $("quick-wins-box").classList.toggle("hidden", quickWins.length === 0);
  } else {
    triagePanel.classList.add("hidden");
  }

  // Category Breakdown
  const catContainer = $("category-bars");
  clearNode(catContainer);
  Object.entries(analysis.category_scores || {}).forEach(([cat, rawVal]) => {
    const val = Math.max(0, Math.min(100, Number(rawVal) || 0));
    const tone = val < 70 ? "is-danger" : val < 85 ? "is-warn" : "is-ok";
    const card = el("div", "cat-card");
    const top = el("div", "cat-top");
    top.appendChild(el("span", "", cat));
    top.appendChild(el("strong", "", String(val)));
    const track = el("div", "progress-track");
    const fill = el("div", `progress-fill ${tone}`);
    fill.style.width = `${val}%`;
    track.appendChild(fill);
    card.appendChild(top);
    card.appendChild(track);
    catContainer.appendChild(card);
  });

  // Findings List
  const findings = analysis.findings || [];
  $("findings-count-badge").textContent = String(findings.length);
  const findingsList = $("findings-list");
  clearNode(findingsList);

  if (findings.length === 0) {
    findingsList.appendChild(el("div", "alert alert-ok", "No blocking defects detected by automated checks."));
  } else {
    findings.forEach((f) => {
      const sev = String(f.severity || "info").toLowerCase();
      const card = el("article", "finding-card");

      const hdr = el("div", "finding-header");
      const left = el("div");
      left.style.display = "flex";
      left.style.flexWrap = "wrap";
      left.style.alignItems = "center";
      left.style.gap = "0.45rem";
      left.appendChild(el("span", `sev-pill sev-${sev}`, sev));
      left.appendChild(el("strong", "", f.title || "Finding"));
      hdr.appendChild(left);
      if (f.line_start) {
        hdr.appendChild(el("span", "hint-text", `Line ${f.line_start}`));
      }
      card.appendChild(hdr);
      card.appendChild(el("p", "hint-text", f.description || ""));

      if (f.impact) {
        card.appendChild(el("div", "alert alert-danger", `Production Impact: ${f.impact}`));
      }

      if (f.suggested_fix) {
        const fixWrap = el("div");
        const fixHdr = el("div", "field-label-row");
        let labelText = "Suggested Fix (Unverified)";
        if (f.is_fix_valid === false) {
          labelText = "Suggested Fix — Syntax Check Failed";
        } else if (f.syntax_confidence === "delimiter-only" || (f.fix_validation_note && f.fix_validation_note.includes("Delimiter-checked"))) {
          labelText = "Suggested Fix (Delimiter-Checked Only)";
        } else if (f.is_fix_valid === true) {
          labelText = "Suggested Fix (Syntax Verified)";
        }
        fixHdr.appendChild(el("span", "badge", labelText));
        const copyBtn = el("button", "btn btn-sm", "Copy");
        copyBtn.type = "button";
        copyBtn.addEventListener("click", () => copyText(f.suggested_fix, copyBtn));
        fixHdr.appendChild(copyBtn);
        fixWrap.appendChild(fixHdr);
        if (f.fix_explanation) {
          fixWrap.appendChild(el("p", "hint-text", f.fix_explanation));
        }
        fixWrap.appendChild(el("pre", "code-block", f.suggested_fix));
        card.appendChild(fixWrap);
      }

      findingsList.appendChild(card);
    });
  }

  // Style Nits Accordion
  const nits = analysis.style_nits || [];
  const nitsWrap = $("nits-collapsible-container");
  const nitsBody = $("nits-content");
  clearNode(nitsBody);
  if (nits.length > 0) {
    nitsWrap.classList.remove("hidden");
    $("nits-count").textContent = String(nits.length);
    nitsBody.classList.add("hidden");
    $("nits-toggle-btn").setAttribute("aria-expanded", "false");
    $("nits-caret").textContent = "▸";
    nits.forEach((n) => {
      const item = el("div");
      const titleLine = n.line_start ? `${n.title} (Line ${n.line_start})` : n.title;
      item.appendChild(el("strong", "", titleLine));
      item.appendChild(el("p", "hint-text", n.description || ""));
      if (n.suggested_fix) {
        item.appendChild(el("pre", "code-block", n.suggested_fix));
      }
      nitsBody.appendChild(item);
    });
  } else {
    nitsWrap.classList.add("hidden");
  }

  // Growth Tips
  const tips = analysis.growth_tips || [];
  const growthSection = $("growth-section");
  const growthBody = $("growth-tips-content");
  clearNode(growthBody);
  if (tips.length > 0) {
    growthSection.classList.remove("hidden");
    tips.forEach((tip) => {
      const block = el("div");
      block.appendChild(el("strong", "", tip.topic || "Best Practice"));
      block.appendChild(el("p", "hint-text", tip.advice || ""));
      if (isSafeHttpUrl(tip.learning_resource)) {
        const a = el("a", "growth-link", "Read Official Documentation");
        a.href = tip.learning_resource.trim();
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        block.appendChild(a);
      }
      growthBody.appendChild(block);
    });
  } else {
    growthSection.classList.add("hidden");
  }

  // Reset feedback form cleanly
  const existingFeedback = data.feedback;
  state.selectedRating = existingFeedback ? Number(existingFeedback.rating) || 0 : 0;
  updateStarUI();
  $("feedback-comment-container").classList.toggle("hidden", state.selectedRating === 0);
  $("feedback-comment").value = existingFeedback && existingFeedback.feedback ? String(existingFeedback.feedback) : "";
  $("feedback-comment").disabled = Boolean(existingFeedback);
  $("rating-label").textContent = state.selectedRating > 0 ? `${state.selectedRating}/5` : "";
  hideBanner("feedback-status-banner");
  $("send-feedback-btn").disabled = true;
  $("send-feedback-btn").textContent = existingFeedback ? "Submitted" : "Submit Feedback";
}

function toggleNits() {
  const body = $("nits-content");
  const btn = $("nits-toggle-btn");
  const isHidden = body.classList.toggle("hidden");
  btn.setAttribute("aria-expanded", isHidden ? "false" : "true");
  $("nits-caret").textContent = isHidden ? "▸" : "▾";
}

function setRating(rating) {
  state.selectedRating = rating;
  updateStarUI();
  $("feedback-comment-container").classList.remove("hidden");
  $("feedback-comment").disabled = false;
  $("rating-label").textContent = `${rating}/5`;
  $("send-feedback-btn").disabled = false;
  $("send-feedback-btn").textContent = "Submit Feedback";
  hideBanner("feedback-status-banner");
}

function updateStarUI() {
  document.querySelectorAll(".star-btn").forEach((btn) => {
    const val = parseInt(btn.dataset.star, 10);
    const active = val <= state.selectedRating;
    const isChecked = val === state.selectedRating;
    btn.classList.toggle("is-active", active);
    btn.textContent = active ? "★" : "☆";
    btn.setAttribute("aria-checked", isChecked ? "true" : "false");
    const isFocusable = state.selectedRating === 0 ? val === 1 : isChecked;
    btn.setAttribute("tabindex", isFocusable ? "0" : "-1");
  });
}

function onStarKeydown(e) {
  const current = parseInt(e.currentTarget.dataset.star, 10);
  let next = current;
  if (e.key === "ArrowRight" || e.key === "ArrowUp") next = Math.min(5, current + 1);
  else if (e.key === "ArrowLeft" || e.key === "ArrowDown") next = Math.max(1, current - 1);
  else if (e.key === "Home") next = 1;
  else if (e.key === "End") next = 5;
  else return;
  e.preventDefault();
  setRating(next);
  const nextBtn = document.querySelector(`.star-btn[data-star="${next}"]`);
  if (nextBtn) nextBtn.focus();
}

async function submitFeedback() {
  const reviewId = state.currentReviewId;
  if (!reviewId || state.selectedRating === 0) return;
  const seq = ++state.feedbackSeq;
  const btn = $("send-feedback-btn");
  const commentBox = $("feedback-comment");
  btn.disabled = true;
  btn.textContent = "Submitting...";
  hideBanner("feedback-status-banner");

  try {
    const res = await fetch(`/api/v1/reviews/${encodeURIComponent(reviewId)}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rating: state.selectedRating,
        feedback: commentBox.value.trim() || `Web UI Rating (${state.selectedRating}/5)`,
        helpful: state.selectedRating >= 3,
      }),
    });
    if (seq !== state.feedbackSeq || state.currentReviewId !== reviewId) return;
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    btn.textContent = "Submitted";
    commentBox.disabled = true;
    showBanner("feedback-status-banner", "ok", "Feedback recorded successfully.");
  } catch (err) {
    if (seq !== state.feedbackSeq || state.currentReviewId !== reviewId) return;
    btn.disabled = false;
    btn.textContent = "Submit Feedback";
    showBanner("feedback-status-banner", "danger", `Could not submit feedback: ${err.message || err}`);
  }
}

/* Secondary Tab 2: History & GDPR Privacy Controls */
async function openHistoryReview(reviewId) {
  const seq = ++state.historyOpenSeq;
  hideBanner("history-banner");
  try {
    const res = await fetch(`/api/v1/review/${encodeURIComponent(reviewId)}`);
    if (seq !== state.historyOpenSeq) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const detail = await res.json();
    if (seq !== state.historyOpenSeq) return;
    state.currentReviewId = detail.review_id;
    state.currentReviewData = detail;
    renderReview(detail, { fromHistory: true });
    switchTab("studio");
    announce(`Loaded historical review ${detail.filename || detail.review_id}.`);
  } catch (err) {
    if (seq !== state.historyOpenSeq) return;
    showBanner("history-banner", "danger", `Could not load review details: ${err.message || err}`);
  }
}

async function loadHistory({ resetOffset = false, clearBanner = true } = {}) {
  if (resetOffset) state.historyOffset = 0;
  if (state.historyController) state.historyController.abort();
  const controller = new AbortController();
  state.historyController = controller;
  const seq = ++state.historySeq;
  const tbody = $("history-table-body");
  clearNode(tbody);
  if (clearBanner) hideBanner("history-banner");

  const params = new URLSearchParams({
    limit: String(HISTORY_PAGE_SIZE),
    offset: String(state.historyOffset),
  });
  const langFilter = $("history-lang-filter").value.trim().toLowerCase();
  const statusFilter = $("history-status-filter").value.trim();
  if (langFilter) params.set("language", langFilter);
  if (statusFilter) params.set("status", statusFilter);

  try {
    const res = await fetch(`/api/v1/reviews?${params.toString()}`, { signal: controller.signal });
    if (seq !== state.historySeq) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (seq !== state.historySeq) return;
    const items = data.items || [];
    state.historyTotal = Number(data.total) || 0;
    $("history-prev-btn").disabled = state.historyOffset <= 0;
    $("history-next-btn").disabled = !data.has_next;
    $("history-page-info").textContent =
      state.historyTotal > 0
        ? `Showing ${state.historyOffset + 1}–${state.historyOffset + items.length} of ${state.historyTotal}`
        : "0 reviews";

    if (items.length === 0) {
      const tr = el("tr");
      const td = el("td", "hint-text", "No reviews recorded yet.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    items.forEach((item) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", item.filename || "snippet"));
      tr.appendChild(el("td", "", item.language));
      tr.appendChild(el("td", "", item.overall_score !== null && item.overall_score !== undefined ? `${item.overall_score}/100` : "—"));
      tr.appendChild(el("td", "", item.verdict || item.status));
      tr.appendChild(el("td", "", item.submitted_at ? new Date(item.submitted_at).toLocaleString() : ""));
      const actionTd = el("td");
      const viewBtn = el("button", "btn btn-sm", "View");
      viewBtn.type = "button";
      viewBtn.addEventListener("click", () => openHistoryReview(item.review_id));
      actionTd.appendChild(viewBtn);
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    });
  } catch (err) {
    if (err && err.name === "AbortError") return;
    if (seq !== state.historySeq) return;
    showBanner("history-banner", "danger", `Failed to load history: ${err.message || err}`);
  }
}

async function exportPrivacyData() {
  const btn = $("export-data-btn");
  if (btn.disabled) return;
  btn.disabled = true;
  hideBanner("history-banner");
  try {
    const res = await fetch("/api/v1/privacy/export");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    downloadBlob(
      JSON.stringify(payload, null, 2),
      "application/json",
      "codeclap-data-export.json"
    );
    showBanner("history-banner", "ok", "Export downloaded.");
  } catch (err) {
    showBanner("history-banner", "danger", `Export failed: ${err.message || err}`);
  } finally {
    btn.disabled = false;
  }
}

function deletePrivacyData() {
  hideBanner("history-banner");
  $("delete-confirm-row").classList.remove("hidden");
  // Focus the non-destructive Cancel button by default to prevent accidental confirmation
  $("cancel-delete-btn").focus();
}

function closeDeleteConfirmDialog() {
  $("delete-confirm-row").classList.add("hidden");
  $("delete-data-btn").focus();
}

async function confirmDeletePrivacyData() {
  const confirmBtn = $("confirm-delete-btn");
  if (confirmBtn.disabled) return;
  confirmBtn.disabled = true;
  hideBanner("history-banner");
  try {
    const res = await fetch("/api/v1/privacy/me", { method: "DELETE" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = data.detail || `HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }
    $("delete-confirm-row").classList.add("hidden");
    // Reset all in-memory Studio, editor, and Growth UI state so deleted data is no longer visible
    state.currentReviewId = null;
    state.currentReviewData = null;
    clearEditor();
    $("review-output").classList.add("hidden");
    $("empty-state").classList.remove("hidden");
    clearNode($("findings-list"));
    clearNode($("alerts-container"));
    clearNode($("growth-kpis"));
    clearNode($("growth-weaknesses"));
    clearNode($("growth-score-history"));
    clearNode($("history-table-body"));
    $("growth-langs").textContent = "—";
    $("growth-skills").textContent = "—";

    const bq = data.bigquery || {};
    const bqStatuses = Object.values(bq).map((entry) => String((entry && entry.status) || "").toLowerCase());
    const hasError = bqStatuses.includes("error");
    const hasDeferred = res.status === 202 || data.status === "pending_erasure" || bqStatuses.includes("pending_streaming_buffer");
    const counts = `Deleted ${data.reviews_deleted || 0} review(s), ${data.sessions_deleted || 0} session(s), and ${data.profiles_deleted || 0} profile(s).`;

    if (hasError) {
      showBanner("history-banner", "danger", `${counts} BigQuery erasure encountered an error — contact your administrator or retry shortly.`);
    } else if (hasDeferred) {
      showBanner("history-banner", "warn", `${counts} BigQuery telemetry erasure is pending streaming-buffer flush; retry after ~90 minutes.`);
    } else {
      showBanner("history-banner", "ok", `${counts} BigQuery telemetry erasure completed.`);
    }
    $("delete-data-btn").focus();
    loadHistory({ resetOffset: true, clearBanner: false });
  } catch (err) {
    showBanner("history-banner", "danger", `Deletion failed: ${err.message || err}`);
  } finally {
    confirmBtn.disabled = false;
  }
}

/* Secondary Tab 3: Growth Profile */
async function loadGrowth() {
  const seq = ++state.growthSeq;
  const kpis = $("growth-kpis");
  clearNode(kpis);
  clearNode($("growth-weaknesses"));
  clearNode($("growth-score-history"));
  hideBanner("growth-banner");
  try {
    const res = await fetch("/api/v1/growth/me");
    if (seq !== state.growthSeq) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const p = await res.json();
    if (seq !== state.growthSeq) return;
    const hasAvg = p.total_reviews > 0 && p.average_score !== null && p.average_score !== undefined;
    const hasRating = p.total_feedback_given > 0 && p.average_feedback_rating !== null && p.average_feedback_rating !== undefined;
    const entries = [
      ["Total Reviews", p.total_reviews || 0],
      ["Average Score", hasAvg ? `${p.average_score}/100` : "—"],
      ["Feedback Given", p.total_feedback_given || 0],
      ["Avg Rating", hasRating ? `${p.average_feedback_rating}/5` : "—"],
    ];
    entries.forEach(([label, val]) => {
      const card = el("div", "kpi-card");
      card.appendChild(el("div", "hint-text", label));
      card.appendChild(el("div", "kpi-value", String(val)));
      kpis.appendChild(card);
    });
    $("growth-langs").textContent = Object.keys(p.languages_used || {}).join(", ") || "None yet";
    $("growth-skills").textContent = (p.recommended_skills || []).join(", ") || "None yet";

    const weaknessList = $("growth-weaknesses");
    const weaknesses = Object.entries(p.recurring_weaknesses || {});
    if (weaknesses.length === 0) {
      weaknessList.appendChild(el("li", "", "None recorded yet"));
    } else {
      weaknesses.sort((a, b) => b[1] - a[1]).slice(0, 8).forEach(([name, count]) => {
        weaknessList.appendChild(el("li", "", `${name}: ${count}`));
      });
    }

    const histList = $("growth-score-history");
    const history = Array.isArray(p.score_history) ? p.score_history.slice(-10).reverse() : [];
    if (history.length === 0) {
      histList.appendChild(el("li", "", "No historical scores yet"));
    } else {
      history.forEach((entry) => {
        const dt = entry.timestamp ? new Date(entry.timestamp).toLocaleDateString() : "";
        histList.appendChild(el("li", "", `${entry.score ?? "—"}/100 (${entry.language || "unknown"})${dt ? ` — ${dt}` : ""}`));
      });
    }
  } catch (err) {
    if (seq !== state.growthSeq) return;
    showBanner("growth-banner", "danger", `Failed to load growth profile: ${err.message || err}`);
  }
}

/* Secondary Tab 4: Team Rules */
async function loadRules({ clearBanner = true } = {}) {
  const seq = ++state.rulesSeq;
  const tbody = $("rules-table-body");
  clearNode(tbody);
  if (clearBanner) hideBanner("rules-banner");
  try {
    const res = await fetch("/api/v1/rules");
    if (seq !== state.rulesSeq) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rules = await res.json();
    if (seq !== state.rulesSeq) return;
    if (!Array.isArray(rules) || rules.length === 0) {
      const tr = el("tr");
      const td = el("td", "hint-text", "No team rules configured yet.");
      td.colSpan = 4;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    rules.forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", r.rule_id));
      tr.appendChild(el("td", "", r.title));
      tr.appendChild(el("td", "", r.language));
      tr.appendChild(el("td", "", r.severity));
      tbody.appendChild(tr);
    });
  } catch (err) {
    if (seq !== state.rulesSeq) return;
    showBanner("rules-banner", "danger", `Failed to load rules: ${err.message || err}`);
  }
}

function renderCsvErrors(errors) {
  const list = $("rules-errors-list");
  clearNode(list);
  if (!Array.isArray(errors) || errors.length === 0) {
    list.classList.add("hidden");
    return;
  }
  errors.slice(0, 10).forEach((msg) => list.appendChild(el("li", "", String(msg))));
  list.classList.remove("hidden");
}

async function uploadRulesCsv() {
  const btn = $("upload-rules-btn");
  if (btn.disabled || !state.canUploadRules) return;
  hideBanner("rules-banner");
  renderCsvErrors([]);
  const input = $("rules-csv-input");
  if (!input.files || !input.files.length) {
    showBanner("rules-banner", "warn", "Select a UTF-8 CSV file first.");
    return;
  }
  const file = input.files[0];
  if (!String(file.name || "").toLowerCase().endsWith(".csv")) {
    showBanner("rules-banner", "warn", "Only .csv files are accepted for team rule uploads.");
    return;
  }
  if (file.size > MAX_CSV_UPLOAD_BYTES) {
    showBanner("rules-banner", "danger", `CSV file '${file.name}' exceeds the ${MAX_CSV_UPLOAD_BYTES.toLocaleString()}-byte limit.`);
    return;
  }
  btn.disabled = true;
  btn.textContent = "Uploading...";
  const fd = new FormData();
  fd.append("file", file);
  try {
    const res = await fetch("/api/v1/rules/upload-csv", { method: "POST", body: fd });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (data && data.detail && typeof data.detail === "object" && Array.isArray(data.detail.errors)) {
        renderCsvErrors(data.detail.errors);
        throw new Error(data.detail.message || `HTTP ${res.status}`);
      }
      const detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || `HTTP ${res.status}`);
      throw new Error(detail);
    }
    showBanner("rules-banner", "ok", `Imported ${data.imported_count} rule(s); rejected ${data.rejected_count}.`);
    renderCsvErrors(data.errors || []);
    input.value = "";
    loadRules({ clearBanner: false });
  } catch (err) {
    showBanner("rules-banner", "danger", `Upload failed: ${err.message || err}`);
  } finally {
    btn.disabled = !state.canUploadRules;
    btn.textContent = "Upload CSV";
  }
}

/* Wire Events on DOMContentLoaded */
document.addEventListener("DOMContentLoaded", () => {
  checkHealth();
  loadCurrentSession();
  checkCustomerEntitlement();
  loadReviewModels();
  updateLineCounter();

  const initialHash = window.location.hash.replace(/^#/, "");
  if (VALID_TABS.includes(initialHash) && initialHash !== "studio") {
    switchTab(initialHash, { updateHash: false });
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    btn.addEventListener("keydown", onTabKeydown);
  });

  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => loadSample(btn.dataset.sample));
  });

  $("code-language").addEventListener("change", onLanguageManualChange);
  $("upload-file-btn").addEventListener("click", () => {
    const picker = $("local-file-picker");
    picker.value = "";
    picker.click();
  });
  $("local-file-picker").addEventListener("change", (e) => {
    if (e.target.files && e.target.files.length > 0) loadCodeFromFile(e.target.files[0]);
  });

  $("clear-editor-btn").addEventListener("click", clearEditor);
  $("submit-btn").addEventListener("click", submitReview);
  $("cancel-btn").addEventListener("click", cancelReview);
  $("nits-toggle-btn").addEventListener("click", toggleNits);
  $("send-feedback-btn").addEventListener("click", submitFeedback);
  $("export-md-btn").addEventListener("click", exportReportMarkdown);
  $("export-json-btn").addEventListener("click", exportReportJson);
  $("print-report-btn").addEventListener("click", () => window.print());

  document.querySelectorAll(".star-btn").forEach((btn) => {
    btn.addEventListener("click", () => setRating(parseInt(btn.dataset.star, 10)));
    btn.addEventListener("keydown", onStarKeydown);
  });

  const editor = $("code-input");
  editor.addEventListener("input", () => {
    updateLineCounter();
    scheduleAutoDetect();
  });
  $("code-filename").addEventListener("input", () => {
    applyLanguageFromFilename($("code-filename").value);
    scheduleAutoDetect();
  });
  editor.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      submitReview();
    } else if (e.key === "Escape") {
      editor.blur();
    }
  });

  // Flicker-free drag & drop using dragDepth counter
  const zone = $("code-editor-zone");
  zone.addEventListener("dragenter", (e) => {
    e.preventDefault();
    e.stopPropagation();
    state.dragDepth += 1;
    zone.classList.add("is-dragover");
  });
  zone.addEventListener("dragover", (e) => {
    e.preventDefault();
    e.stopPropagation();
  });
  zone.addEventListener("dragleave", (e) => {
    e.preventDefault();
    e.stopPropagation();
    state.dragDepth = Math.max(0, state.dragDepth - 1);
    if (state.dragDepth === 0) zone.classList.remove("is-dragover");
  });
  zone.addEventListener("drop", (e) => {
    e.preventDefault();
    e.stopPropagation();
    state.dragDepth = 0;
    zone.classList.remove("is-dragover");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      loadCodeFromFile(e.dataTransfer.files[0]);
    }
  });

  if (typeof window.addEventListener === "function") {
    window.addEventListener("hashchange", () => {
      const hashTab = window.location.hash.replace(/^#/, "");
      switchTab(VALID_TABS.includes(hashTab) ? hashTab : "studio", { updateHash: false });
    });
    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("drop", (e) => e.preventDefault());
  }

  $("refresh-history-btn").addEventListener("click", () => loadHistory({ resetOffset: true }));
  $("history-lang-filter").addEventListener("input", () => {
    clearTimeout(state.historyFilterTimer);
    state.historyFilterTimer = setTimeout(() => loadHistory({ resetOffset: true }), 300);
  });
  $("history-lang-filter").addEventListener("change", () => {
    clearTimeout(state.historyFilterTimer);
    loadHistory({ resetOffset: true });
  });
  $("history-status-filter").addEventListener("change", () => loadHistory({ resetOffset: true }));
  $("history-prev-btn").addEventListener("click", () => {
    state.historyOffset = Math.max(0, state.historyOffset - HISTORY_PAGE_SIZE);
    loadHistory();
  });
  $("history-next-btn").addEventListener("click", () => {
    state.historyOffset += HISTORY_PAGE_SIZE;
    loadHistory();
  });
  $("export-data-btn").addEventListener("click", exportPrivacyData);
  $("delete-data-btn").addEventListener("click", deletePrivacyData);
  $("confirm-delete-btn").addEventListener("click", confirmDeletePrivacyData);
  $("cancel-delete-btn").addEventListener("click", closeDeleteConfirmDialog);
  $("delete-confirm-row").addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeDeleteConfirmDialog();
    }
  });
async function savePostmortemRule() {
  const btn = $("save-postmortem-btn");
  if (!btn || btn.disabled || !state.canUploadRules) return;
  const noteInput = $("postmortem-note-input");
  const svcInput = $("postmortem-service-input");
  const note = noteInput ? noteInput.value.trim() : "";
  if (note.length < 5) {
    showBanner("rules-banner", "warn", "Enter at least 5 characters describing the incident lesson.");
    return;
  }
  btn.disabled = true;
  hideBanner("rules-banner");
  try {
    const res = await fetch("/api/v1/rules/postmortem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        incident_note: note,
        target_service: svcInput && svcInput.value.trim() ? svcInput.value.trim() : null,
        language: "all",
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${res.status}`);
    }
    if (noteInput) noteInput.value = "";
    if (svcInput) svcInput.value = "";
    showBanner("rules-banner", "ok", `Saved Team Memory rule ${data.rule_id}.`);
    loadRules({ clearBanner: false });
  } catch (err) {
    showBanner("rules-banner", "danger", `Could not save postmortem rule: ${err.message || err}`);
  } finally {
    btn.disabled = !state.canUploadRules;
  }
}

  $("refresh-growth-btn").addEventListener("click", loadGrowth);
  $("upload-rules-btn").addEventListener("click", uploadRulesCsv);
  if ($("save-postmortem-btn")) $("save-postmortem-btn").addEventListener("click", savePostmortemRule);
});
