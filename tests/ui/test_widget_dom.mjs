import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const INDEX_HTML = fs.readFileSync(path.join(ROOT, "app", "static", "index.html"), "utf8");
const APP_JS = fs.readFileSync(path.join(ROOT, "app", "static", "app.js"), "utf8");

function makeClassList() {
  const set = new Set();
  return {
    add(...names) { names.forEach((n) => set.add(n)); },
    remove(...names) { names.forEach((n) => set.delete(n)); },
    contains(name) { return set.has(name); },
    toggle(name, force) {
      if (force === undefined) {
        if (set.has(name)) { set.delete(name); return false; }
        set.add(name); return true;
      }
      if (force) set.add(name); else set.delete(name);
      return Boolean(force);
    },
    toString() { return [...set].join(" "); },
  };
}

function makeElement(tag, id = "") {
  const listeners = new Map();
  const attrs = new Map();
  const children = [];
  const el = {
    tagName: String(tag || "div").toUpperCase(),
    id,
    className: "",
    classList: makeClassList(),
    dataset: {},
    style: {},
    value: "",
    textContent: "",
    title: "",
    href: "",
    target: "",
    rel: "",
    type: "",
    disabled: false,
    colSpan: 1,
    files: [],
    focused: false,
    children,
    get firstChild() { return children[0] || null; },
    appendChild(child) { children.push(child); return child; },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx >= 0) children.splice(idx, 1);
      return child;
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
      if (k === "class") {
        el.className = String(v);
        String(v).split(/\s+/).filter(Boolean).forEach((c) => el.classList.add(c));
      }
      if (k.startsWith("data-")) {
        const key = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        el.dataset[key] = String(v);
      }
    },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      const e = { target: el, currentTarget: el, preventDefault() {}, stopPropagation() {}, ...evt };
      for (const fn of listeners.get(e.type) || []) fn(e);
    },
    click() { el.dispatchEvent({ type: "click" }); },
    focus() { el.focused = true; },
    blur() { el.focused = false; },
    select() {},
  };
  return el;
}

function collectText(node) {
  let out = node.textContent || "";
  for (const ch of node.children || []) out += " " + collectText(ch);
  return out;
}

function createHarness(fetchHandler) {
  const byId = new Map();
  const docListeners = new Map();
  const tabBtns = [];
  const tabPanels = [];
  const starBtns = [];
  const sampleBtns = [];

  // Parse every id="..." from real index.html so missing DOM ids fail loudly
  for (const m of INDEX_HTML.matchAll(/<([a-zA-Z0-9-]+)\b[^>]*\bid="([^"]+)"[^>]*>/g)) {
    const [, tag, id] = m;
    const node = makeElement(tag, id);
    if (m[0].includes('class="') && m[0].match(/class="([^"]+)"/)[1].split(/\s+/).includes("hidden")) {
      node.classList.add("hidden");
    }
    byId.set(id, node);
  }
  for (const name of ["studio", "history", "growth", "rules"]) {
    const btn = byId.get(`tab-${name}`);
    btn.dataset.tab = name;
    btn.setAttribute("aria-selected", name === "studio" ? "true" : "false");
    btn.setAttribute("tabindex", name === "studio" ? "0" : "-1");
    tabBtns.push(btn);
    tabPanels.push(byId.get(`panel-${name}`));
  }
  for (let i = 1; i <= 5; i += 1) {
    const sb = makeElement("button");
    sb.dataset.star = String(i);
    sb.setAttribute("role", "radio");
    sb.setAttribute("aria-checked", "false");
    starBtns.push(sb);
  }
  for (const key of ["secrets", "perf", "multidiff", "clean"]) {
    const b = makeElement("button");
    b.dataset.sample = key;
    sampleBtns.push(b);
  }

  const document = {
    body: makeElement("body"),
    getElementById(id) {
      return byId.get(id) || null;
    },
    createElement(tag) {
      return makeElement(tag);
    },
    querySelectorAll(sel) {
      if (sel === ".tab-btn") return tabBtns;
      if (sel === ".tab-panel") return tabPanels;
      if (sel === ".star-btn") return starBtns;
      if (sel === "[data-sample]") return sampleBtns;
      return [];
    },
    querySelector(sel) {
      const starMatch = sel.match(/^\.star-btn\[data-star="(\d+)"\]$/);
      if (starMatch) return starBtns[Number(starMatch[1]) - 1] || null;
      return null;
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    execCommand() { return true; },
  };

  const windowObj = {
    location: { hash: "#studio" },
    history: { replaceState(_s, _t, h) { windowObj.location.hash = h; } },
    print() {},
  };

  const ctx = {
    document,
    window: windowObj,
    navigator: {},
    fetch: fetchHandler,
    URL: {
      ...URL,
      createObjectURL: () => "blob:mock",
      revokeObjectURL: () => {},
    },
    URLSearchParams,
    Blob,
    FormData,
    AbortController,
    setTimeout,
    clearTimeout,
    console,
  };
  ctx.URL = Object.assign(
    function URLCtor(u) { return new URL(u); },
    { createObjectURL: () => "blob:mock", revokeObjectURL: () => {} }
  );

  vm.runInNewContext(APP_JS, ctx, { filename: "app/static/app.js" });
  for (const fn of docListeners.get("DOMContentLoaded") || []) fn();

  return { byId, tabBtns, tabPanels, starBtns, sampleBtns, windowObj, ctx };
}

test("widget boot enforces health status check and role-gated CSV upload", async () => {
  const h = createHarness(async (url) => {
    if (String(url).includes("/health/ready")) {
      return new Response(JSON.stringify({ status: "degraded", version: "1.2.3" }), { status: 200 });
    }
    if (String(url).includes("/api/v1/sessions/me")) {
      return new Response(JSON.stringify({ email: "dev@co.example", role: "engineer" }), { status: 200 });
    }
    if (String(url).includes("/api/v1/review/models")) {
      return new Response(
        JSON.stringify({
          default_model: "gemini-4-neon",
          providers: { gemini: true, openai: false, anthropic: false },
          models: [
            { id: "gemini-4-neon", provider: "gemini", display_name: "Gemini 4 Neon", is_default: true, is_provider_best: true, available: true },
            { id: "gpt-6.3-astra", provider: "openai", display_name: "GPT-6.3 Astra", is_default: false, is_provider_best: true, available: false, unavailable_reason: "Requires OPENAI_API_KEY configuration" },
            { id: "claude-opus-5-6", provider: "anthropic", display_name: "Claude Opus 5.6", is_default: false, is_provider_best: true, available: false, unavailable_reason: "Requires ANTHROPIC_API_KEY configuration" },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response("{}", { status: 200 });
  });
  await new Promise((r) => setTimeout(r, 30));

  assert.equal(h.byId.get("system-status-text").textContent, "degraded");
  assert.equal(h.byId.get("user-identity-badge").textContent, "dev@co.example (engineer)");
  assert.equal(h.byId.get("rules-csv-input").disabled, true);
  assert.equal(h.byId.get("upload-rules-btn").disabled, true);
  assert.equal(h.byId.get("rules-role-note").classList.contains("hidden"), false);
  assert.equal(h.byId.get("model-provider-note").textContent, "1/3 providers live");
  assert.equal(h.byId.get("review-model").children.length, 3);
  assert.equal(h.byId.get("review-model").children[1].children[0].disabled, true);
});

test("widget keyboard nav, star radiogroup glyphs, clearEditor disposal, and XSS-safe rendering", async () => {
  let submitCalls = 0;
  let resolveSubmit;
  const h = createHarness(async (url) => {
    const s = String(url);
    if (s.includes("/health/ready")) {
      return new Response(JSON.stringify({ status: "ready", version: "1.0.0" }), { status: 200 });
    }
    if (s.includes("/api/v1/sessions/me")) {
      return new Response(JSON.stringify({ email: "lead@co.example", role: "reviewer" }), { status: 200 });
    }
    if (s.includes("/api/v1/review/submit")) {
      submitCalls += 1;
      return await new Promise((resolve) => { resolveSubmit = resolve; });
    }
    if (s.includes("/api/v1/growth/me")) {
      return new Response(
        JSON.stringify({
          total_reviews: 0,
          average_score: 0,
          total_feedback_given: 0,
          average_feedback_rating: null,
          languages_used: {},
          recommended_skills: [],
          recurring_weaknesses: { security: 2 },
          score_history: [{ score: 88, language: "python", timestamp: "2026-12-25T00:00:00Z" }],
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ items: [], total: 0, has_next: false }), { status: 200 });
  });
  await new Promise((r) => setTimeout(r, 30));

  // Reviewer can upload CSV
  assert.equal(h.byId.get("upload-rules-btn").disabled, false);

  // Tab ArrowRight moves focus/selection & updates roving tabindex
  h.tabBtns[0].dispatchEvent({ type: "keydown", key: "ArrowRight" });
  assert.equal(h.tabBtns[1].getAttribute("aria-selected"), "true");
  assert.equal(h.tabBtns[1].getAttribute("tabindex"), "0");
  assert.equal(h.tabBtns[0].getAttribute("tabindex"), "-1");
  assert.equal(h.windowObj.location.hash, "#history");

  // Growth tab renders falsy-0 honestly + weaknesses & score history
  h.tabBtns[2].click();
  await new Promise((r) => setTimeout(r, 20));
  assert.match(collectText(h.byId.get("growth-weaknesses")), /security: 2/);
  assert.match(collectText(h.byId.get("growth-score-history")), /88\/100/);

  // Ctrl+Enter double-submit guard fires only one request while in flight
  h.tabBtns[0].click();
  h.byId.get("code-input").value = "def f(): return 1";
  h.byId.get("code-input").dispatchEvent({ type: "keydown", ctrlKey: true, key: "Enter" });
  h.byId.get("code-input").dispatchEvent({ type: "keydown", ctrlKey: true, key: "Enter" });
  assert.equal(submitCalls, 1);
  assert.equal(h.byId.get("submit-btn").disabled, true);

  resolveSubmit(
    new Response(
      JSON.stringify({
        review_id: "rev-w1",
        redactions_count: 1,
        redactions: [{ secret_type: "AWS_ACCESS_KEY" }],
        is_safe_prompt: false,
        risk_score: 0.9,
        flags: ["OVERRIDE_INSTRUCTIONS"],
        pruning_summary: {
          pruned_files_count: 1,
          reduction_percentage: 50,
          tokens_saved_estimate: 100,
          supply_chain_warnings: ["http://evil.example/pkg.tgz"],
        },
        analysis: {
          overall_score: 150,
          verdict: "UNKNOWN_VERDICT",
          summary: "<img src=x onerror=alert(1)>",
          model_used: "prompt-guard-blocked",
          findings: [
            {
              severity: "high",
              title: "XSS <script>alert(1)</script>",
              description: "Test",
              line_start: 1,
              suggested_fix: "safe()",
              is_fix_valid: true,
              validation_method: "ast",
            },
          ],
        },
      }),
      { status: 201 }
    )
  );
  await new Promise((r) => setTimeout(r, 30));

  // Score clamped 150 -> 100; unknown verdict -> Needs Human Review; alerts rendered
  assert.equal(h.byId.get("score-value").textContent, "100");
  assert.equal(h.byId.get("verdict-pill").textContent, "Needs Human Review");
  const alertText = collectText(h.byId.get("alerts-container"));
  assert.match(alertText, /Prompt-Injection Guard Blocked/);
  assert.match(alertText, /Supply-Chain Alert/);
  assert.match(alertText, /AWS_ACCESS_KEY/);

  // Star radiogroup updates glyphs & roving tabindex
  h.starBtns[0].dispatchEvent({ type: "keydown", key: "ArrowRight" });
  assert.equal(h.starBtns[0].textContent, "★");
  assert.equal(h.starBtns[1].textContent, "★");
  assert.equal(h.starBtns[2].textContent, "☆");
  assert.equal(h.starBtns[1].getAttribute("aria-checked"), "true");
  assert.equal(h.starBtns[1].getAttribute("tabindex"), "0");

  // Clear editor resets language back to auto and wipes fields
  h.byId.get("code-language").value = "python";
  h.byId.get("clear-editor-btn").click();
  assert.equal(h.byId.get("code-language").value, "auto");
  assert.equal(h.byId.get("code-input").value, "");
});

test("Branch 40: fail-closed CSV controls, line-1 indent preservation, safe delete dialog & BQ deferral banner", async () => {
  let submittedCode = "";
  let detectCodeLen = 0;
  const h = createHarness(async (url, init = {}) => {
    const s = String(url);
    if (s.includes("/health/ready")) return new Response(JSON.stringify({ status: "ready" }), { status: 200 });
    if (s.includes("/api/v1/sessions/me")) return new Response("Unauthorized", { status: 401 });
    if (s.includes("/api/v1/review/detect-language")) {
      detectCodeLen = JSON.parse(init.body).code.length;
      return new Response(JSON.stringify({ detected_language: "python", confidence: 0.9, detected_by: "heuristic", is_ambiguous: false }), { status: 200 });
    }
    if (s.includes("/api/v1/review/submit")) {
      submittedCode = JSON.parse(init.body).code;
      return new Response(
        JSON.stringify({
          review_id: "rev-ind",
          redactions_count: 1,
          redactions: [{ secret_type: "API_KEY" }],
          sanitized_code: "    x = '<REDACTED_CREDENTIAL:1>'",
          pruning_summary: { pruned_files_count: 1, reviewed_files_count: 0, reduction_percentage: 100, tokens_saved_estimate: 50 },
          analysis: { overall_score: 80, verdict: "COMMENT", summary: "ok", model_used: "mock", findings: [] },
        }),
        { status: 201 }
      );
    }
    if (s.includes("/api/v1/privacy/me") && init.method === "DELETE") {
      return new Response(
        JSON.stringify({
          status: "pending_erasure",
          reviews_deleted: 2,
          sessions_deleted: 1,
          profiles_deleted: 1,
          bigquery: { review_events: { status: "pending_streaming_buffer" } },
        }),
        { status: 202 }
      );
    }
    return new Response(JSON.stringify({ items: [], total: 0, has_next: false }), { status: 200 });
  });
  await new Promise((r) => setTimeout(r, 30));

  // Fail-closed: 401 keeps CSV upload disabled
  assert.equal(h.byId.get("rules-csv-input").disabled, true);
  assert.equal(h.byId.get("upload-rules-btn").disabled, true);

  // Leading indentation on line 1 preserved on submit
  h.byId.get("code-input").value = "    def indented():\n        return 1";
  h.byId.get("submit-btn").click();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(submittedCode, "    def indented():\n        return 1");
  assert.match(collectText(h.byId.get("analyzer-chips")), /SAST: N\/A/);
  assert.match(collectText(h.byId.get("alerts-container")), /Inspect Redacted Payload/);

  // Auto-detect caps payload to 16,384 chars
  h.byId.get("code-input").value = "a".repeat(30000);
  h.ctx.triggerAutoDetect();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(detectCodeLen, 16384);

  // Delete confirmation dialog focuses Cancel safely and closes on Escape
  h.byId.get("delete-data-btn").click();
  assert.equal(h.byId.get("cancel-delete-btn").focused, true);
  assert.equal(h.byId.get("confirm-delete-btn").focused, false);
  h.byId.get("delete-confirm-row").dispatchEvent({ type: "keydown", key: "Escape" });
  assert.equal(h.byId.get("delete-confirm-row").classList.contains("hidden"), true);
  assert.equal(h.byId.get("delete-data-btn").focused, true);

  // Confirmed deletion with 202 pending_streaming_buffer shows warn banner and clears editor/growth
  h.byId.get("growth-langs").textContent = "python";
  h.byId.get("delete-data-btn").click();
  h.byId.get("confirm-delete-btn").click();
  await new Promise((r) => setTimeout(r, 30));
  assert.match(h.byId.get("history-banner").className, /alert-warn/);
  assert.match(h.byId.get("history-banner").textContent, /pending streaming-buffer flush/);
  assert.equal(h.byId.get("code-input").value, "");
  assert.equal(h.byId.get("growth-langs").textContent, "—");
});

test("Branch 56: model inversion, tier1-only, quiet mode payload flags and enterprise chips", async () => {
  let lastPayload = null;
  const h = createHarness(async (url, init = {}) => {
    const s = String(url);
    if (s.includes("/health/ready")) return new Response(JSON.stringify({ status: "ready" }), { status: 200 });
    if (s.includes("/api/v1/sessions/me")) return new Response(JSON.stringify({ email: "dev@co.example", role: "engineer" }), { status: 200 });
    if (s.includes("/api/v1/review/submit")) {
      lastPayload = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          review_id: "rev-56",
          model_inversion_info: { inverted: true, reason: "Routed claude -> gemini-4-neon" },
          packet_summary: { reduction_pct: 42.5, estimated_tokens_saved: 320, tier1_skipped_llm: false },
          resolved_findings: [{ rule_id: "OLD-1" }],
          slop_summary: { slop_score: 92, total_findings: 1 },
          blast_radius_summary: { risk_level: "HIGH", routing_recommendation: "senior_security_review" },
          mcp_security_summary: { is_safe: false, total_findings: 2 },
          evidence_gate_summary: { suppressed_speculative_count: 3 },
          analysis: { overall_score: 70, verdict: "COMMENT", summary: "ok", model_used: "gemini-4-neon", findings: [] },
        }),
        { status: 201 }
      );
    }
    return new Response("{}", { status: 200 });
  });
  await new Promise((r) => setTimeout(r, 30));

  // Engineer cannot save postmortem rule
  assert.equal(h.byId.get("save-postmortem-btn").disabled, true);

  h.byId.get("model-inversion-toggle").checked = true;
  h.byId.get("author-model-select").value = "claude";
  h.byId.get("quiet-mode-toggle").checked = true;
  h.byId.get("compress-context-toggle").checked = true;
  h.byId.get("tier1-only-toggle").checked = false;
  h.byId.get("code-input").value = "def ok(): return 1";
  h.byId.get("submit-btn").click();
  await new Promise((r) => setTimeout(r, 30));

  assert.equal(lastPayload.model_inversion, true);
  assert.equal(lastPayload.author_model, "claude");
  assert.equal(lastPayload.quiet_mode, true);
  assert.equal(lastPayload.compress_context, true);
  assert.equal(lastPayload.tier1_only, false);

  const chipText = collectText(h.byId.get("analyzer-chips"));
  assert.match(chipText, /Slop: Score 92/);
  assert.match(chipText, /Blast: HIGH/);
  assert.match(chipText, /MCP: 2 risk/);
  assert.match(chipText, /Evidence: 3 quieted/);
  const alertText = collectText(h.byId.get("alerts-container"));
  assert.match(alertText, /Model Inversion:/);
  assert.match(alertText, /42\.5% smaller/);
  assert.match(alertText, /Auto-Resolve: 1 previous finding/);
});
