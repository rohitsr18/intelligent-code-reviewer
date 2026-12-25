/* Code Sarathi — Production Client Controller (CSP strict, XSS-safe DOM rendering) */
"use strict";

const MAX_UPLOAD_BYTES = 500000;
const REVIEW_TIMEOUT_MS = 45000;

const SAMPLES = {
  secrets: {
    lang: "python",
    filename: "auth_service.py",
    context: "Review authentication helper for credential exposure",
    code: [
      "def connect_service():",
      '    api_token = "ghp_111122223333444455556666777788889999"',
      '    db_password = "ExampleProdPassword123!"',
      '    return api_token, db_password',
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
  ".sh": "bash",
  ".bash": "bash",
  ".zsh": "bash",
  ".kt": "kotlin",
  ".swift": "swift",
};

const state = {
  currentReviewId: null,
  selectedRating: 0,
  userManuallySelectedLanguage: false,
  autoDetectTimer: null,
  filePillTimer: null,
  activeAbortController: null,
};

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

function isSafeHttpUrl(raw) {
  if (!raw || typeof raw !== "string") return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" || parsed.protocol === "http:";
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

/* Tab Navigation */
function switchTab(tabId) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabId;
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `panel-${tabId}`);
  });
  if (tabId === "history") loadHistory();
  if (tabId === "growth") loadGrowth();
  if (tabId === "rules") loadRules();
}

/* Health Check — honest status reporting */
async function checkHealth() {
  const pill = $("system-status-pill");
  const label = $("system-status-text");
  const versionBadge = $("app-version-badge");
  try {
    const res = await fetch("/health/ready");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    pill.classList.remove("is-offline");
    pill.classList.add("is-online");
    label.textContent = "Online";
    if (data && data.version && versionBadge) {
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
  const lower = filename.toLowerCase();
  let matched = null;
  if (lower.endsWith("dockerfile") || lower.includes("dockerfile.")) {
    matched = "dockerfile";
  } else {
    for (const [ext, lang] of Object.entries(EXT_TO_LANG)) {
      if (lower.endsWith(ext)) {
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
  const reader = new FileReader();
  reader.onload = (e) => {
    const content = typeof e.target.result === "string" ? e.target.result : "";
    if (content.includes("\u0000")) {
      showBanner(
        "studio-error-banner",
        "danger",
        `File '${file.name}' appears to be binary and cannot be reviewed as source code.`
      );
      return;
    }
    $("code-filename").value = file.name;
    $("code-input").value = content;
    updateLineCounter();
    applyLanguageFromFilename(file.name);
    scheduleAutoDetect();
    showFileLoadedStatus(file.name, content ? content.split("\n").length : 0);
  };
  reader.onerror = () => {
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
  state.autoDetectTimer = setTimeout(triggerAutoDetect, 350);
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
  try {
    const res = await fetch("/api/v1/review/detect-language", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code || " ", filename: filename || null }),
    });
    if (!res.ok) return;
    const data = await res.json();
    badge.classList.remove("hidden");
    if (data.is_ambiguous) {
      badge.textContent = "Ambiguous — select language";
      badge.title = "Detection confidence is low; please choose a language manually.";
    } else {
      const pct = Math.round((data.confidence || 0) * 100);
      badge.textContent = `Auto: ${data.detected_language} (${pct}%)`;
      badge.title = `Detected via ${data.detected_by}`;
    }
  } catch {
    badge.classList.add("hidden");
  }
}

/* Review Submission with AbortController timeout & cancel support */
function cancelReview() {
  if (state.activeAbortController) {
    state.activeAbortController.abort();
  }
}

async function submitReview() {
  hideBanner("studio-error-banner");
  const code = $("code-input").value.trim();
  if (!code) {
    showBanner("studio-error-banner", "warn", "Enter or upload source code or a git diff to review.");
    $("code-input").focus();
    return;
  }

  const language = $("code-language").value;
  const filename = $("code-filename").value.trim() || null;
  const context = $("code-context").value.trim() || null;
  const minSeverity = $("min-severity").value;

  const submitBtn = $("submit-btn");
  const cancelBtn = $("cancel-btn");
  submitBtn.disabled = true;
  submitBtn.textContent = "Analyzing...";
  cancelBtn.classList.remove("hidden");

  const controller = new AbortController();
  state.activeAbortController = controller;
  const timer = setTimeout(() => controller.abort(), REVIEW_TIMEOUT_MS);

  try {
    const res = await fetch("/api/v1/review/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        code,
        language,
        filename,
        context,
        min_severity: minSeverity,
        repo_name: "workbench",
      }),
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      const msg = errData.detail || errData.message || `Server returned HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }

    const data = await res.json();
    state.currentReviewId = data.review_id;
    renderReview(data);
  } catch (err) {
    if (err && err.name === "AbortError") {
      showBanner("studio-error-banner", "warn", "Review request was cancelled or timed out.");
    } else {
      showBanner("studio-error-banner", "danger", `Review failed: ${err.message || err}`);
    }
  } finally {
    clearTimeout(timer);
    state.activeAbortController = null;
    submitBtn.disabled = false;
    submitBtn.textContent = "Run Review";
    cancelBtn.classList.add("hidden");
  }
}

/* Safe Clipboard Copy with fallback */
function copyText(text, btn) {
  const markDone = (ok) => {
    const orig = btn.textContent;
    btn.textContent = ok ? "Copied" : "Copy failed";
    setTimeout(() => { btn.textContent = orig; }, 1600);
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

/* Render Review Result (strictly DOM APIs — zero innerHTML) */
function renderReview(data) {
  $("empty-state").classList.add("hidden");
  $("review-output").classList.remove("hidden");

  const analysis = data.analysis || {};
  const score = Number.isFinite(analysis.overall_score) ? analysis.overall_score : 0;
  $("score-value").textContent = String(score);

  const arc = $("score-ring-stroke");
  arc.style.strokeDashoffset = String(100 - Math.max(0, Math.min(100, score)));
  const verdict = analysis.verdict || (score < 70 ? "REQUEST_CHANGES" : score < 85 ? "COMMENT" : "APPROVE");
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
  } else {
    arc.classList.add("is-ok");
    verdictPill.classList.add("is-ok");
    verdictPill.textContent = "Approved (Human Review Required)";
  }

  $("summary-headline").textContent = analysis.summary || "Review completed.";
  $("meta-latency").textContent = `${analysis.evaluation_latency_ms || 0} ms`;
  $("meta-speedup").textContent = `${analysis.parallel_speedup_factor || 1.0}x`;
  $("meta-engine").textContent = analysis.model_used || "unknown";

  // Truncation / Fallback Warnings
  const statusAlerts = $("alerts-container");
  clearNode(statusAlerts);

  if (analysis.is_truncated && analysis.truncation_warning) {
    statusAlerts.appendChild(el("div", "alert alert-warn", `Partial Recovery: ${analysis.truncation_warning}`));
  }
  if (analysis.is_fallback) {
    statusAlerts.appendChild(el("div", "alert alert-warn", "Fallback Mode: Upstream AI unavailable; deterministic local heuristics were used."));
  }

  if (data.redactions_count > 0) {
    const types = Array.from(new Set((data.redactions || []).map((r) => String(r.secret_type || "SECRET")))).join(", ");
    const msg = `Pre-LLM DLP masked ${data.redactions_count} pattern match(es) (${types}) before model calls. Review locally and rotate exposed credentials.`;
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

  // Analyzer Summary Chips
  const chips = $("analyzer-chips");
  clearNode(chips);
  const chipSpecs = [
    ["SAST", data.sast_summary ? `${data.sast_summary.total_findings} finding(s)` : "Clean"],
    ["Deps", data.dependency_audit ? `${data.dependency_audit.vulnerable_packages_count} vuln / ${data.dependency_audit.license_violations_count} lic` : "N/A"],
    ["Tests", data.test_audit_summary ? `${data.test_audit_summary.findings.length} note(s)` : "OK"],
    ["Intent", data.intent_audit_summary ? `Score ${data.intent_audit_summary.intent_alignment_score}` : "N/A"],
    ["Drift", data.contract_drift_summary ? `${data.contract_drift_summary.breaking_changes_count} breaking` : "None"],
    ["Arch", data.architecture_lint_summary ? `Score ${data.architecture_lint_summary.overall_arch_score}` : "Compliant"],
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
        } else if (f.fix_validation_note && f.fix_validation_note.includes("Delimiter-checked")) {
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
    nits.forEach((n) => {
      const item = el("div");
      const titleLine = n.line_start ? `${n.title} (Line ${n.line_start})` : n.title;
      item.appendChild(el("strong", "", titleLine));
      item.appendChild(el("p", "hint-text", n.description || ""));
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
  state.selectedRating = 0;
  updateStarUI();
  $("feedback-comment-container").classList.add("hidden");
  $("feedback-comment").value = "";
  $("feedback-comment").disabled = false;
  $("rating-label").textContent = "";
  hideBanner("feedback-status-banner");
  $("send-feedback-btn").disabled = true;
  $("send-feedback-btn").textContent = "Submit Feedback";
}

function toggleNits() {
  const body = $("nits-content");
  const btn = $("nits-toggle-btn");
  const isHidden = body.classList.toggle("hidden");
  btn.setAttribute("aria-expanded", isHidden ? "false" : "true");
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
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-checked", val === state.selectedRating ? "true" : "false");
  });
}

async function submitFeedback() {
  if (!state.currentReviewId || state.selectedRating === 0) return;
  const btn = $("send-feedback-btn");
  const commentBox = $("feedback-comment");
  btn.disabled = true;
  btn.textContent = "Submitting...";
  hideBanner("feedback-status-banner");

  try {
    const res = await fetch(`/api/v1/reviews/${encodeURIComponent(state.currentReviewId)}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rating: state.selectedRating,
        feedback: commentBox.value.trim() || `Web UI Rating (${state.selectedRating}/5)`,
        helpful: state.selectedRating >= 3,
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    btn.textContent = "Submitted";
    commentBox.disabled = true;
    showBanner("feedback-status-banner", "ok", "Feedback recorded successfully.");
  } catch (err) {
    btn.disabled = false;
    btn.textContent = "Submit Feedback";
    showBanner("feedback-status-banner", "danger", `Could not submit feedback: ${err.message || err}`);
  }
}

/* Secondary Tab 2: History & GDPR Privacy Controls */
async function loadHistory() {
  const tbody = $("history-table-body");
  clearNode(tbody);
  hideBanner("history-banner");
  try {
    const res = await fetch("/api/v1/reviews?limit=25&offset=0");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const items = data.items || [];
    if (items.length === 0) {
      const tr = el("tr");
      const td = el("td", "hint-text", "No reviews recorded yet.");
      td.colSpan = 5;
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
      tbody.appendChild(tr);
    });
  } catch (err) {
    showBanner("history-banner", "danger", `Failed to load history: ${err.message || err}`);
  }
}

async function exportPrivacyData() {
  hideBanner("history-banner");
  try {
    const res = await fetch("/api/v1/privacy/export");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "code-sarathi-data-export.json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showBanner("history-banner", "ok", "Export downloaded.");
  } catch (err) {
    showBanner("history-banner", "danger", `Export failed: ${err.message || err}`);
  }
}

async function deletePrivacyData() {
  hideBanner("history-banner");
  const confirmBox = $("delete-confirm-row");
  confirmBox.classList.remove("hidden");
}

async function confirmDeletePrivacyData() {
  hideBanner("history-banner");
  try {
    const res = await fetch("/api/v1/privacy/me", { method: "DELETE" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    $("delete-confirm-row").classList.add("hidden");
    showBanner(
      "history-banner",
      "ok",
      `Deleted ${data.reviews_deleted || 0} review(s), ${data.sessions_deleted || 0} session(s), and ${data.profiles_deleted || 0} profile(s).`
    );
    loadHistory();
  } catch (err) {
    showBanner("history-banner", "danger", `Deletion failed: ${err.message || err}`);
  }
}

/* Secondary Tab 3: Growth Profile */
async function loadGrowth() {
  const kpis = $("growth-kpis");
  clearNode(kpis);
  hideBanner("growth-banner");
  try {
    const res = await fetch("/api/v1/growth/me");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const p = await res.json();
    const entries = [
      ["Total Reviews", p.total_reviews || 0],
      ["Average Score", p.average_score ? `${p.average_score}/100` : "—"],
      ["Feedback Given", p.total_feedback_given || 0],
      ["Avg Rating", p.average_feedback_rating ? `${p.average_feedback_rating}/5` : "—"],
    ];
    entries.forEach(([label, val]) => {
      const card = el("div", "kpi-card");
      card.appendChild(el("div", "hint-text", label));
      card.appendChild(el("div", "kpi-value", String(val)));
      kpis.appendChild(card);
    });
    $("growth-langs").textContent = Object.keys(p.languages_used || {}).join(", ") || "None yet";
    $("growth-skills").textContent = (p.recommended_skills || []).join(", ") || "None yet";
  } catch (err) {
    showBanner("growth-banner", "danger", `Failed to load growth profile: ${err.message || err}`);
  }
}

/* Secondary Tab 4: Team Rules */
async function loadRules() {
  const tbody = $("rules-table-body");
  clearNode(tbody);
  hideBanner("rules-banner");
  try {
    const res = await fetch("/api/v1/rules");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rules = await res.json();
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
    showBanner("rules-banner", "danger", `Failed to load rules: ${err.message || err}`);
  }
}

async function uploadRulesCsv() {
  hideBanner("rules-banner");
  const input = $("rules-csv-input");
  if (!input.files || !input.files.length) {
    showBanner("rules-banner", "warn", "Select a UTF-8 CSV file first.");
    return;
  }
  const fd = new FormData();
  fd.append("file", input.files[0]);
  try {
    const res = await fetch("/api/v1/rules/upload-csv", { method: "POST", body: fd });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || `HTTP ${res.status}`);
      throw new Error(detail);
    }
    showBanner("rules-banner", "ok", `Imported ${data.imported_count} rule(s); rejected ${data.rejected_count}.`);
    input.value = "";
    loadRules();
  } catch (err) {
    showBanner("rules-banner", "danger", `Upload failed: ${err.message || err}`);
  }
}

/* Wire Events on DOMContentLoaded */
document.addEventListener("DOMContentLoaded", () => {
  checkHealth();
  updateLineCounter();

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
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

  document.querySelectorAll(".star-btn").forEach((btn) => {
    btn.addEventListener("click", () => setRating(parseInt(btn.dataset.star, 10)));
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

  // Drag & drop support
  const zone = $("code-editor-zone");
  ["dragenter", "dragover"].forEach((evt) => {
    zone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      zone.classList.add("is-dragover");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    zone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      zone.classList.remove("is-dragover");
    });
  });
  zone.addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      loadCodeFromFile(e.dataTransfer.files[0]);
    }
  });

  $("refresh-history-btn").addEventListener("click", loadHistory);
  $("export-data-btn").addEventListener("click", exportPrivacyData);
  $("delete-data-btn").addEventListener("click", deletePrivacyData);
  $("confirm-delete-btn").addEventListener("click", confirmDeletePrivacyData);
  $("cancel-delete-btn").addEventListener("click", () => $("delete-confirm-row").classList.add("hidden"));
  $("upload-rules-btn").addEventListener("click", uploadRulesCsv);
});
