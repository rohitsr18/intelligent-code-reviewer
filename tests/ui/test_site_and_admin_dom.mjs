import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const SITE_HTML = fs.readFileSync(path.join(ROOT, "app", "static", "site.html"), "utf8");
const SITE_JS = fs.readFileSync(path.join(ROOT, "app", "static", "site.js"), "utf8");
const ADMIN_HTML = fs.readFileSync(path.join(ROOT, "app", "static", "admin.html"), "utf8");
const ADMIN_JS = fs.readFileSync(path.join(ROOT, "app", "static", "admin.js"), "utf8");

function makeClassList(initial = []) {
  const set = new Set(initial);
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

function makeElement(tag, id = "", attrsInit = {}) {
  const listeners = new Map();
  const attrs = new Map(Object.entries(attrsInit));
  const children = [];
  const initClasses = (attrsInit.class || "").split(/\s+/).filter(Boolean);
  const el = {
    tagName: String(tag || "div").toUpperCase(),
    id,
    type: attrsInit.type || "",
    className: initClasses.join(" "),
    classList: makeClassList(initClasses),
    value: attrsInit.value || "",
    checked: Boolean("checked" in attrsInit),
    textContent: "",
    disabled: false,
    colSpan: 1,
    min: attrsInit.min || "",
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
      if (k === "id") el.id = String(v);
      if (k === "class") {
        el.className = String(v);
        el.classList = makeClassList(String(v).split(/\s+/).filter(Boolean));
      }
    },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type, extra = {}) {
      const evt = {
        type,
        target: el,
        currentTarget: el,
        key: extra.key || "",
        preventDefault() {},
        stopPropagation() {},
        ...extra,
      };
      for (const fn of listeners.get(type) || []) fn(evt);
      return evt;
    },
    click() { return el.dispatch("click"); },
    reset() {
      // Simulate form reset across elements registered under same form isn't needed deeply
    },
    focus() { el.focused = true; },
    querySelectorAll() { return []; },
  };
  return el;
}

function parseHtmlElements(html) {
  const byId = new Map();
  const byClass = new Map();
  const tagRe = /<(input|select|button|form|div|span|section|main|header|footer|pre|p|ul|tbody|h[1-3]|a|label|strong|option)\b([^>]*)>/gi;
  let m;
  while ((m = tagRe.exec(html)) !== null) {
    const tag = m[1];
    const attrStr = m[2];
    const attrs = {};
    const attrRe = /([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g;
    let am;
    while ((am = attrRe.exec(attrStr)) !== null) {
      attrs[am[1]] = am[2] !== undefined ? am[2] : "";
    }
    const el = makeElement(tag, attrs.id || "", attrs);
    if (el.id) byId.set(el.id, el);
    for (const cls of (attrs.class || "").split(/\s+/).filter(Boolean)) {
      if (!byClass.has(cls)) byClass.set(cls, []);
      byClass.get(cls).push(el);
    }
  }
  return { byId, byClass };
}

function makeSandbox(html, fetchImpl) {
  const { byId, byClass } = parseHtmlElements(html);
  const docListeners = new Map();
  const timers = [];
  const copied = [];
  const document = {
    activeElement: null,
    getElementById(id) { return byId.get(id) || null; },
    createElement(tag) { return makeElement(tag); },
    querySelectorAll(sel) {
      if (sel.startsWith(".")) return byClass.get(sel.slice(1)) || [];
      return [];
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatch(type, extra = {}) {
      for (const fn of docListeners.get(type) || []) fn({ type, ...extra });
    },
  };
  const ctx = {
    document,
    window: {
      scrollY: 0,
      addEventListener() {},
      matchMedia() { return { matches: true }; }, // disable background intervals in tests
      crypto: { randomUUID: () => "11111111-2222-3333-4444-555555555555" },
    },
    navigator: {
      clipboard: { async writeText(t) { copied.push(t); } },
    },
    fetch: fetchImpl,
    setTimeout: (fn) => { fn(); return 1; },
    clearTimeout() {},
    setInterval: (fn) => { timers.push(fn); return timers.length; },
    clearInterval() {},
    requestAnimationFrame: (fn) => fn(1000),
    performance: { now: () => 0 },
    Intl,
    URLSearchParams,
    console,
    encodeURIComponent,
    Number,
    String,
    Boolean,
    Array,
    Object,
    JSON,
    Math,
    Date,
    parseInt,
    parseFloat,
  };
  return { ctx, byId, byClass, document, copied };
}

async function flush(ticks = 12) {
  for (let i = 0; i < ticks; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
}

const SAMPLE_COUNTRIES = [
  {
    country_code: "US", country_name: "United States", currency: "USD",
    minor_unit_exponent: 2, tax_name: "Sales Tax", tax_rate_bps: 0, tax_rate_pct: 0,
    rate_type: "state_dependent", reverse_charge_supported: false,
    tax_id_label: "EIN / Resale Cert", tax_note: "US state tax varies.",
  },
  {
    country_code: "IN", country_name: "India", currency: "INR",
    minor_unit_exponent: 2, tax_name: "GST", tax_rate_bps: 1800, tax_rate_pct: 18,
    rate_type: "standard_flat", reverse_charge_supported: true,
    tax_id_label: "GSTIN", tax_note: "18% GST applies in India.",
  },
  {
    country_code: "JP", country_name: "Japan", currency: "JPY",
    minor_unit_exponent: 0, tax_name: "JCT", tax_rate_bps: 1000, tax_rate_pct: 10,
    rate_type: "standard_flat", reverse_charge_supported: true,
    tax_id_label: "T-Number", tax_note: "10% JCT applies in Japan.",
  },
];

function makeSharedState() {
  const subs = [];
  const payments = [];
  const audits = [];
  const alerts = [];
  return { subs, payments, audits, alerts };
}

function makeMockBackend(state, { adminAllowed = true } = {}) {
  return async function mockFetch(url, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const body = opts.body ? JSON.parse(opts.body) : null;
    const jsonResp = (status, data) => ({
      ok: status >= 200 && status < 300,
      status,
      async json() { return data; },
    });

    if (url.startsWith("/api/v1/public/catalog")) {
      const cc = url.includes("country=IN") ? "IN" : url.includes("country=JP") ? "JP" : "US";
      const ac = SAMPLE_COUNTRIES.find((c) => c.country_code === cc);
      const mult = cc === "IN" ? 8400 : cc === "JP" ? 153 : 100;
      return jsonResp(200, {
        active_country: ac,
        countries: SAMPLE_COUNTRIES,
        plans: [
          { id: "community_byok", name: "Community / BYOK", min_seats: 1, unit_monthly_minor: 0, annual_discount_pct: 15, currency: ac.currency, minor_unit_exponent: ac.minor_unit_exponent, features: ["BYOK"], recommended: false },
          { id: "team_flat", name: "Team Flat", min_seats: 1, unit_monthly_minor: 19 * mult, annual_discount_pct: 15, currency: ac.currency, minor_unit_exponent: ac.minor_unit_exponent, features: ["Unlimited PRs"], recommended: true },
          { id: "enterprise_vpc", name: "Enterprise VPC", min_seats: 5, unit_monthly_minor: 49 * mult, annual_discount_pct: 15, currency: ac.currency, minor_unit_exponent: ac.minor_unit_exponent, features: ["VPC"], recommended: false },
        ],
        platforms: [
          { id: "macos", name: "macOS", subtitle: "Apple Silicon & Intel", requirements: "macOS 13+", shell: "Terminal (zsh)", install_command: "source .venv/bin/activate", launch_command: "uvicorn app.main:app", highlights: ["Gatekeeper"] },
          { id: "windows", name: "Windows", subtitle: "Win 10/11", requirements: "PowerShell", shell: "PowerShell", install_command: ".\\.venv\\Scripts\\Activate.ps1", launch_command: "uvicorn app.main:app", highlights: ["PowerShell Gatekeeper"] },
          { id: "both", name: "macOS + Windows", subtitle: "Mixed teams", requirements: "Any", shell: "zsh / PS", install_command: "python scripts/pr_review_bot.py", launch_command: "uvicorn app.main:app", highlights: ["Unified policy"] },
        ],
        features: [
          { group: "developers", tag: "Speed", title: "Model-Inversion", summary: "Anti-echo-chamber" },
          { group: "enterprise", tag: "Risk", title: "Blast-Radius", summary: "Risk routing" },
          { group: "architecture", tag: "Mesh", title: "9 Services", summary: "Isolated" },
        ],
        payments_enabled: false,
        fx_disclaimer: "Indicative FX.",
      });
    }

    if (url === "/api/v1/public/quote" && method === "POST") {
      const ac = SAMPLE_COUNTRIES.find((c) => c.country_code === body.country_code) || SAMPLE_COUNTRIES[0];
      const base = body.plan_tier === "community_byok" ? 0 : body.plan_tier === "enterprise_vpc" ? 49 : 19;
      const mult = ac.country_code === "IN" ? 8400 : ac.country_code === "JP" ? 153 : 100;
      const gross = base * mult * body.seats * (body.billing_cycle === "annual" ? 12 : 1);
      const disc = body.billing_cycle === "annual" ? Math.round(gross * 0.15) : 0;
      const sub = gross - disc;
      const rc = body.is_b2b && body.customer_tax_id && ac.reverse_charge_supported && ac.country_code !== "US";
      const tax = rc ? 0 : Math.round((sub * ac.tax_rate_bps) / 10000);
      return jsonResp(200, {
        ...ac, gross_subtotal_minor: gross, discount_minor: disc, subtotal_minor: sub,
        effective_tax_rate_pct: rc ? 0 : ac.tax_rate_pct, tax_amount_minor: tax, total_minor: sub + tax,
        reverse_charge_applied: Boolean(rc), tax_disclaimer: "Indicative tax.",
      });
    }

    if (url === "/api/v1/public/subscribe" && method === "POST") {
      const ac = SAMPLE_COUNTRIES.find((c) => c.country_code === body.country_code) || SAMPLE_COUNTRIES[0];
      const mult = ac.country_code === "IN" ? 8400 : ac.country_code === "JP" ? 153 : 100;
      const sub = 19 * mult * body.seats;
      const tax = Math.round((sub * ac.tax_rate_bps) / 10000);
      const subId = `sub-test-${state.subs.length + 1}`;
      const payId = `pay-test-${state.payments.length + 1}`;
      const subRec = {
        subscription_id: subId, org_id: body.org_id, org_name: body.org_name,
        platform: body.platform, country_code: ac.country_code, currency: ac.currency,
        minor_unit_exponent: ac.minor_unit_exponent, plan_tier: body.plan_tier,
        status: "trialing", subtotal_minor: sub, tax_name: ac.tax_name,
        tax_rate_pct: ac.tax_rate_pct, tax_amount_minor: tax,
        total_with_tax_minor: sub + tax, reverse_charge_applied: false, seats: body.seats,
      };
      const payRec = {
        payment_id: payId, org_id: body.org_id, country_code: ac.country_code,
        currency: ac.currency, minor_unit_exponent: ac.minor_unit_exponent,
        subtotal_minor: sub, tax_name: ac.tax_name, tax_rate_pct: ac.tax_rate_pct,
        tax_amount_minor: tax, total_minor: sub + tax, status: "pending",
        provider: "manual", recorded_at: "2026-12-26T09:00:00Z",
      };
      state.subs.push(subRec);
      state.payments.push(payRec);
      state.audits.push({
        timestamp: "2026-12-26T09:00:00Z", actor_email: "bi***g@winindia.in",
        action: "website_subscription_requested", target: `${subId}:${body.org_id}`,
      });
      return jsonResp(201, {
        subscription_id: subId, payment_id: payId,
        subscription_status: "trialing", payment_status: "pending",
        mode: "invoice_pending_admin_confirmation", plan_name: "Team Flat",
        billing_cycle: body.billing_cycle, platform_name: body.platform === "windows" ? "Windows" : "macOS",
        country_code: ac.country_code, currency: ac.currency, minor_unit_exponent: ac.minor_unit_exponent,
        tax_name: ac.tax_name, tax_rate_pct: ac.tax_rate_pct, tax_amount_minor: tax,
        total_minor: sub + tax, install_command: ".\\.venv\\Scripts\\Activate.ps1",
      });
    }

    if (url.startsWith("/api/v1/admin/")) {
      if (!adminAllowed) return jsonResp(403, { detail: "Forbidden" });
      if (url.startsWith("/api/v1/admin/overview")) {
        return jsonResp(200, {
          admin_email: "admin@company.local",
          config: { payments_enabled: false },
          performance: { availability_pct: 99.9, requests_per_min: 42, error_rate_pct: 0.1, p50_latency_ms: 45, p95_latency_ms: 190, p99_latency_ms: 340, uptime_seconds: 900, top_slow_endpoints: [{ endpoint: "POST /api/v1/review/submit", count: 10, errors_5xx: 0, avg_latency_ms: 120, p95_latency_ms: 190 }] },
          billing: { mrr_cents: 159600, mrr_tax_minor: 28728, mrr_total_minor: 188328, collected_revenue_cents: 0, currency: "INR", minor_unit_exponent: 2, multi_currency: false, subscriptions_active: 1, subscriptions_past_due: 0, payments_failed: 0, totals_by_currency: { INR: { currency: "INR", minor_unit_exponent: 2, mrr_subtotal_minor: 159600, mrr_tax_minor: 28728, mrr_total_minor: 188328, collected_total_minor: 0, collected_tax_minor: 0, subscriptions_active: 1 } } },
          active_alerts: state.alerts,
          recent_audit: state.audits,
        });
      }
      if (url === "/api/v1/admin/tax-profiles") {
        return jsonResp(200, { seller_country: "US", profiles: SAMPLE_COUNTRIES, disclaimer: "Indicative tax." });
      }
      if (url === "/api/v1/admin/tax-quote" && method === "POST") {
        const ac = SAMPLE_COUNTRIES.find((c) => c.country_code === body.country_code) || SAMPLE_COUNTRIES[0];
        const tax = Math.round((body.subtotal_minor * ac.tax_rate_bps) / 10000);
        return jsonResp(200, { ...ac, subtotal_minor: body.subtotal_minor, effective_tax_rate_pct: ac.tax_rate_pct, tax_amount_minor: tax, total_minor: body.subtotal_minor + tax, reverse_charge_applied: false });
      }
      if (url === "/api/v1/admin/subscriptions" && method === "GET") return jsonResp(200, state.subs);
      if (url.startsWith("/api/v1/admin/payments") && method === "GET") return jsonResp(200, state.payments);
      if (url.includes("/acknowledge") && method === "POST") {
        state.alerts[0].status = "acknowledged";
        return jsonResp(200, state.alerts[0]);
      }
      if (url.includes("/resolve") && method === "POST") {
        state.alerts.length = 0;
        return jsonResp(200, { status: "resolved" });
      }
      if (url.endsWith("/status") && method === "PUT") {
        state.subs[0].status = body.status;
        return jsonResp(200, state.subs[0]);
      }
    }
    return jsonResp(404, { detail: `Unhandled mock URL: ${url}` });
  };
}

test("public /site DOM flows: demo tabs, macOS/Windows switcher, INR & JPY pricing, checkout sync into /admin", async () => {
  const shared = makeSharedState();
  shared.alerts.push({ alert_id: "alt-1", severity: "warning", title: "Test Alert", message: "Check latency", status: "active" });

  // 1) Boot real site.js
  const site = makeSandbox(SITE_HTML, makeMockBackend(shared));
  vm.runInNewContext(SITE_JS, site.ctx, { filename: "site.js" });
  site.document.dispatch("DOMContentLoaded");
  await flush();

  // Plans & features rendered
  assert.equal(site.byId.get("plans-grid").children.length, 3);
  assert.equal(site.byId.get("features-grid").children.length, 3);

  // Switch demo tab + pause toggle
  site.byClass.get("demo-tab")[2].click();
  await flush();
  assert.match(site.byId.get("demo-window-title").textContent, /mcp-security-gate/);
  site.byId.get("demo-toggle-btn").click();
  assert.equal(site.byId.get("demo-toggle-btn").textContent, "Play");

  // Feature filter works
  site.byClass.get("filter-pill")[2].click();
  assert.equal(site.byId.get("features-grid").children.length, 1);

  // Switch OS macOS -> Windows and copy PowerShell command
  site.byClass.get("os-btn")[1].click();
  await flush();
  assert.equal(site.byId.get("os-title").textContent, "Windows");
  assert.match(site.byId.get("os-install-cmd").textContent, /Activate\.ps1/);
  site.byId.get("copy-install-btn").click();
  await flush();
  assert.match(site.copied[0], /Activate\.ps1/);

  // Switch country -> IN (INR + 18% GST) and Annual cycle
  site.byId.get("pricing-country").value = "IN";
  site.byId.get("pricing-country").dispatch("change");
  await flush();
  assert.match(site.byId.get("pricing-tax-strip").textContent, /INR/);
  assert.match(site.byId.get("pricing-tax-strip").textContent, /GST 18%/);
  site.byId.get("cycle-annual").click();
  const teamChildren = site.byId.get("plans-grid").children[1].children;
  assert.match(teamChildren[2].textContent, /1,356\.60/);
  assert.match(teamChildren[3].textContent, /15% off/);

  // Open checkout modal via Windows CTA, verify quote, submit, confirm receipt
  site.byId.get("os-subscribe-cta").click();
  await flush();
  assert.equal(site.byId.get("checkout-backdrop").classList.contains("hidden"), false);
  assert.match(site.byId.get("q-tax-label").textContent, /GST \(18%\)/);

  site.byId.get("co-org-id").value = "win-in-labs";
  site.byId.get("co-org-name").value = "Win India Labs";
  site.byId.get("co-email").value = "billing@winindia.in";
  site.byId.get("co-seats").value = "2";
  site.byId.get("co-terms").checked = true;
  site.byId.get("checkout-form").dispatch("submit");
  await flush();

  assert.equal(site.byId.get("checkout-receipt").classList.contains("hidden"), false);
  assert.match(site.byId.get("rcpt-install-cmd").textContent, /Activate\.ps1/);
  assert.equal(shared.subs.length, 1);
  assert.equal(shared.subs[0].platform, "windows");
  assert.equal(shared.subs[0].currency, "INR");

  // Escape closes checkout modal
  site.document.dispatch("keydown", { key: "Escape" });
  assert.equal(site.byId.get("checkout-backdrop").classList.contains("hidden"), true);

  // Switch country -> JP (zero-decimal JPY formatting)
  site.byId.get("pricing-country").value = "JP";
  site.byId.get("pricing-country").dispatch("change");
  await flush();
  assert.match(site.byId.get("pricing-tax-strip").textContent, /JPY/);

  // 2) Boot real admin.js and confirm LIVE SYNC of the Windows/INR subscription from /site!
  const adm = makeSandbox(ADMIN_HTML, makeMockBackend(shared, { adminAllowed: true }));
  vm.runInNewContext(ADMIN_JS, adm.ctx, { filename: "admin.js" });
  adm.document.dispatch("DOMContentLoaded");
  await flush();

  assert.equal(adm.byId.get("admin-dashboard").classList.contains("hidden"), false);
  assert.equal(adm.byId.get("admin-forbidden").classList.contains("hidden"), true);
  assert.equal(adm.byId.get("subs-table-body").children.length, 1);
  assert.equal(adm.byId.get("subs-table-body").children[0].children[2].textContent, "windows");
  assert.match(adm.byId.get("subs-table-body").children[0].children[3].textContent, /IN \/ INR/);
  assert.equal(adm.byId.get("payments-table-body").children.length, 1);
  assert.equal(adm.byId.get("audit-table-body").children.length, 1);
  assert.equal(adm.byId.get("currency-breakdown").children.length, 1);

  // Admin alert acknowledge & resolve buttons work
  assert.equal(adm.byId.get("active-alerts-count").textContent, "1");
  const alertActions = adm.byId.get("alerts-feed").children[0].children[1];
  alertActions.children[0].click(); // Acknowledge
  await flush();
  assert.equal(shared.alerts[0].status, "acknowledged");
  const alertActions2 = adm.byId.get("alerts-feed").children[0].children[1];
  alertActions2.children[0].click(); // Resolve
  await flush();
  assert.equal(adm.byId.get("active-alerts-count").textContent, "0");

  // Client-side validation rejects non-numeric subscription amount cleanly
  adm.byId.get("sub-amount-major").value = "abc";
  adm.byId.get("create-sub-form").dispatch("submit");
  await flush();
  assert.match(adm.byId.get("admin-error-banner").textContent, /valid non-negative number/);

  // 3) Non-admin sees 403 panel cleanly and dashboard stays hidden
  const nonAdm = makeSandbox(ADMIN_HTML, makeMockBackend(shared, { adminAllowed: false }));
  vm.runInNewContext(ADMIN_JS, nonAdm.ctx, { filename: "admin.js" });
  nonAdm.document.dispatch("DOMContentLoaded");
  await flush();
  assert.equal(nonAdm.byId.get("admin-forbidden").classList.contains("hidden"), false);
  assert.equal(nonAdm.byId.get("admin-dashboard").classList.contains("hidden"), true);
});
