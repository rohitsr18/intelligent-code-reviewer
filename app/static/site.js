/* Code Sarathi Dynamic Website — Strict CSP, zero innerHTML, synced with /api/v1/public & /admin */
"use strict";

const DEMO_SCENARIOS = {
  inversion: {
    title: "code-sarathi • model-inversion",
    badges: ["Author: Claude", "Reviewer: Gemini", "Anti-Echo-Chamber"],
    code:
      "def refund_order(order_id, amount):\n" +
      "    order = db.get(order_id)\n" +
      "    # Missed idempotency & race condition check\n" +
      "    order.status = 'refunded'\n" +
      "    gateway.refund(order.charge_id, amount)",
    finding:
      "HIGH [Evidence: lines 2-5]: Check-then-act race allows double refunds. Add atomic DB lock + Idempotency-Key before calling gateway.refund().",
  },
  redaction: {
    title: "code-sarathi • pre-push-gatekeeper",
    badges: ["macOS / Windows CLI", "15+ Secrets Masked", "Zero Leak"],
    code:
      "- STRIPE_KEY=\"sk_live_[REDACTED_SECRET]\"\n" +
      "- # PROPRIETARY_BEGIN ... PROPRIETARY_END\n" +
      "+ STRIPE_KEY=\"[REDACTED_SECRET_1]\"\n" +
      "+ # [REDACTED_PROPRIETARY_BLOCK_1]",
    finding:
      "PRE-PUSH SAFE: Sensitive token and proprietary block redacted locally on your machine before building the compressed AST Review Packet.",
  },
  mcp: {
    title: "code-sarathi • mcp-security-gate",
    badges: ["AI-Native Security", "Tool Scope Guard", "OWASP LLM"],
    code:
      "@mcp.tool(scopes=['*'])\n" +
      "def run_admin_query(sql: str):\n" +
      "    return db.execute(f'SELECT * FROM users WHERE {sql}')",
    finding:
      "CRITICAL [MCP-001]: Overly permissive '*' tool scope + unsanitized prompt-to-SQL sink. Enforce least-privilege scope and parameterized queries.",
  },
  slop: {
    title: "code-sarathi • ai-slop-detector",
    badges: ["Hallucination Check", "Dead Code", "Branch Test Gap"],
    code:
      "class AbstractUserFactoryWrapper:\n" +
      "    def build(self, name):\n" +
      "        return httpx.get_magic_json(name)  # hallucinated API",
    finding:
      "MEDIUM [SLOP-004]: Unnecessary abstraction layer + unknown library method httpx.get_magic_json(). Remove wrapper and use verified httpx.get().json().",
  },
};

const DEMO_KEYS = ["inversion", "redaction", "mcp", "slop"];
let demoIndex = 0;
let demoTimer = null;
let demoPaused = false;

let catalogData = null;
let activeCountry = "US";
let activeCycle = "monthly";
let activePlatform = "macos";
let activeFeatureFilter = "all";
let selectedPlanId = "team_flat";
let lastTriggerEl = null;
let currentIdemKey = "";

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
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

function fmtMoney(minor, currency = "USD", exponent = 2) {
  const exp = Number.isInteger(exponent) ? exponent : 2;
  const amount = (Number(minor) || 0) / 10 ** exp;
  try {
    return new Intl.NumberFormat(undefined, {
      style: "currency",
      currency,
      minimumFractionDigits: exp,
      maximumFractionDigits: exp,
    }).format(amount);
  } catch {
    return `${currency} ${amount.toFixed(exp)}`;
  }
}

function makeIdemKey() {
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    return `sub-${window.crypto.randomUUID()}`;
  }
  return `sub-${Date.now()}-${Math.random().toString(16).slice(2, 12)}`;
}

async function copyText(text, btn) {
  const orig = btn.textContent;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    }
    btn.textContent = "Copied!";
  } catch {
    btn.textContent = "Select & Copy";
  }
  setTimeout(() => {
    btn.textContent = orig;
  }, 1600);
}

/* Header scroll polish */
window.addEventListener("scroll", () => {
  const hdr = $("site-header");
  if (hdr) hdr.classList.toggle("is-scrolled", window.scrollY > 12);
});

/* Scroll reveal & animated metric counters */
function setupObservers() {
  const prefersReduced =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const reveals = document.querySelectorAll(".reveal");
  if (!("IntersectionObserver" in window) || prefersReduced) {
    reveals.forEach((n) => n.classList.add("is-visible"));
    return;
  }
  const obs = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-visible");
        entry.target.querySelectorAll("[data-count]").forEach(animateCounter);
        obs.unobserve(entry.target);
      });
    },
    { threshold: 0.14 }
  );
  reveals.forEach((n) => obs.observe(n));
}

function animateCounter(node) {
  const target = Number(node.getAttribute("data-count"));
  const suffix = node.getAttribute("data-suffix") || "";
  if (!Number.isFinite(target) || target === 0) {
    node.textContent = `${target}${suffix}`;
    return;
  }
  const start = performance.now();
  const dur = 850;
  function tick(now) {
    const progress = Math.min(1, (now - start) / dur);
    const eased = 1 - (1 - progress) ** 3;
    node.textContent = `${Math.round(target * eased)}${suffix}`;
    if (progress < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

/* Interactive hero demo switcher */
function renderDemo(key) {
  const data = DEMO_SCENARIOS[key];
  if (!data) return;
  const stage = $("demo-stage");
  stage.classList.add("is-swapping");
  setTimeout(() => {
    $("demo-window-title").textContent = data.title;
    const badges = $("demo-badges");
    clearNode(badges);
    data.badges.forEach((b) => badges.appendChild(el("span", "badge-glow", b)));
    $("demo-code").textContent = data.code;
    $("demo-finding").textContent = data.finding;
    stage.classList.remove("is-swapping");
  }, 150);

  document.querySelectorAll(".demo-tab").forEach((tab) => {
    const active = tab.getAttribute("data-demo") === key;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
  });
}

function startDemoLoop() {
  if (demoTimer) clearInterval(demoTimer);
  const prefersReduced =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (prefersReduced || demoPaused) return;
  demoTimer = setInterval(() => {
    demoIndex = (demoIndex + 1) % DEMO_KEYS.length;
    renderDemo(DEMO_KEYS[demoIndex]);
  }, 4500);
}

/* Feature grid */
function renderFeatures() {
  const grid = $("features-grid");
  clearNode(grid);
  if (!catalogData) return;
  const list = (catalogData.features || []).filter(
    (f) => activeFeatureFilter === "all" || f.group === activeFeatureFilter
  );
  list.forEach((f) => {
    const card = el("article", "feature-card");
    card.appendChild(el("span", "feature-tag", f.tag));
    card.appendChild(el("h3", "", f.title));
    card.appendChild(el("p", "", f.summary));
    grid.appendChild(card);
  });
}

/* macOS / Windows switcher */
function getPlatformMeta(osId) {
  if (!catalogData || !Array.isArray(catalogData.platforms)) return null;
  return catalogData.platforms.find((p) => p.id === osId) || catalogData.platforms[0];
}

function renderPlatformPanel(osId) {
  activePlatform = osId;
  const meta = getPlatformMeta(osId);
  if (!meta) return;
  const panel = $("os-panel");
  panel.classList.add("is-swapping");
  setTimeout(() => {
    $("os-badge").textContent = meta.shell;
    $("os-title").textContent = meta.name;
    $("os-subtitle").textContent = meta.subtitle;
    $("os-reqs").textContent = meta.requirements;
    const ul = $("os-highlights");
    clearNode(ul);
    meta.highlights.forEach((h) => ul.appendChild(el("li", "", h)));
    $("os-shell-label").textContent = `${meta.shell} — Local Gatekeeper Quickstart`;
    $("os-install-cmd").textContent = meta.install_command;
    $("os-launch-cmd").textContent = meta.launch_command;
    $("os-subscribe-cta").textContent = `Subscribe for ${meta.name}`;
    panel.classList.remove("is-swapping");
  }, 120);

  document.querySelectorAll(".os-btn").forEach((btn) => {
    const active = btn.getAttribute("data-os") === osId;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  if ($("pricing-platform")) $("pricing-platform").value = osId;
}

/* Country dropdowns & localized pricing cards */
function populateCountries(selectId, countries, selected) {
  const sel = $(selectId);
  if (!sel) return;
  clearNode(sel);
  countries.forEach((c) => {
    const opt = el(
      "option",
      "",
      `${c.country_name} — ${c.currency} (${c.tax_name} ${c.tax_rate_pct}%)`
    );
    opt.value = c.country_code;
    sel.appendChild(opt);
  });
  sel.value = selected;
}

function renderPricing() {
  if (!catalogData) return;
  const ac = catalogData.active_country;
  $("pricing-tax-strip").textContent =
    `Showing prices for ${ac.country_name} in ${ac.currency} • Applicable tax: ${ac.tax_name} ${ac.tax_rate_pct}% ` +
    (ac.reverse_charge_supported ? "(B2B reverse charge eligible cross-border)" : `(${ac.rate_type.replace("_", " ")})`);
  $("pricing-disclaimer").textContent = `${catalogData.fx_disclaimer} ${ac.tax_note}`;

  const grid = $("plans-grid");
  clearNode(grid);
  (catalogData.plans || []).forEach((plan) => {
    const card = el("article", `plan-card${plan.recommended ? " is-recommended" : ""}`);
    if (plan.recommended) card.appendChild(el("span", "badge-glow", "Most Popular"));
    card.appendChild(el("h3", "", plan.name));

    const isFree = plan.unit_monthly_minor === 0;
    const displayMinor =
      activeCycle === "annual" && !isFree
        ? Math.round(plan.unit_monthly_minor * (1 - plan.annual_discount_pct / 100))
        : plan.unit_monthly_minor;
    const priceLabel = isFree
      ? fmtMoney(0, plan.currency, plan.minor_unit_exponent)
      : fmtMoney(displayMinor, plan.currency, plan.minor_unit_exponent);
    card.appendChild(el("div", "plan-price", priceLabel));
    card.appendChild(
      el(
        "div",
        "plan-meta",
        isFree
          ? "Forever free with BYOK • macOS & Windows"
          : `per seat / month${activeCycle === "annual" ? " (billed annually, 15% off)" : ""} • min ${plan.min_seats} seat${plan.min_seats > 1 ? "s" : ""} + ${ac.tax_name}`
      )
    );

    const ul = el("ul", "plan-features");
    plan.features.forEach((feat) => ul.appendChild(el("li", "", feat)));
    card.appendChild(ul);

    const cta = el(
      "button",
      `btn ${plan.recommended ? "btn-primary" : "btn-outline"}`,
      isFree ? "Activate Free Tier" : `Choose ${plan.name}`
    );
    cta.type = "button";
    cta.addEventListener("click", () => openCheckout(plan.id, cta));
    card.appendChild(cta);
    grid.appendChild(card);
  });
}

async function fetchCatalog(countryCode) {
  const res = await fetch(`/api/v1/public/catalog?country=${encodeURIComponent(countryCode)}`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  catalogData = await res.json();
  activeCountry = catalogData.active_country.country_code;
  populateCountries("pricing-country", catalogData.countries, activeCountry);
  populateCountries("co-country", catalogData.countries, activeCountry);
  renderFeatures();
  renderPlatformPanel(activePlatform);
  renderPricing();
}

/* Checkout modal synced with /api/v1/public/quote & /api/v1/public/subscribe */
function getPlan(planId) {
  return (catalogData && catalogData.plans.find((p) => p.id === planId)) || null;
}

function getCountry(code) {
  return (catalogData && catalogData.countries.find((c) => c.country_code === code)) || null;
}

function openCheckout(planId, triggerEl) {
  const plan = getPlan(planId);
  if (!plan) return;
  selectedPlanId = planId;
  lastTriggerEl = triggerEl || document.activeElement;
  currentIdemKey = makeIdemKey();

  $("checkout-form").classList.remove("hidden");
  $("checkout-receipt").classList.add("hidden");
  $("checkout-error").classList.add("hidden");
  $("checkout-title").textContent = `Subscribe — ${plan.name}`;
  $("checkout-subtitle").textContent =
    plan.unit_monthly_minor === 0
      ? "Instant activation synced with Admin Console — zero card required."
      : "Server-verified pricing & country tax. No raw card numbers collected here.";

  $("co-country").value = activeCountry;
  $("co-platform").value = activePlatform;
  $("co-cycle").value = activeCycle;
  $("co-seats").min = String(plan.min_seats);
  $("co-seats").value = String(Math.max(plan.min_seats, Number($("co-seats").value) || plan.min_seats));
  $("co-mode-badge").textContent = catalogData.payments_enabled
    ? "Stripe Confirmation Required"
    : "PCI-Safe Invoice Sync";

  $("checkout-backdrop").classList.remove("hidden");
  $("co-org-id").focus();
  refreshCheckoutQuote();
}

function closeCheckout() {
  $("checkout-backdrop").classList.add("hidden");
  if (lastTriggerEl && typeof lastTriggerEl.focus === "function") lastTriggerEl.focus();
}

async function refreshCheckoutQuote() {
  const countryCode = $("co-country").value || activeCountry;
  const cMeta = getCountry(countryCode);
  if (cMeta) $("co-tax-id-label").textContent = `${cMeta.tax_id_label} (optional)`;

  const seats = Math.max(1, parseInt($("co-seats").value, 10) || 1);
  try {
    const res = await fetch("/api/v1/public/quote", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        plan_tier: selectedPlanId,
        country_code: countryCode,
        seats,
        billing_cycle: $("co-cycle").value,
        platform: $("co-platform").value,
        customer_tax_id: $("co-tax-id").value.trim() || null,
        is_b2b: Boolean($("co-b2b").checked),
      }),
    });
    if (!res.ok) {
      $("q-note").textContent = "Check country / Tax ID input to view tax calculation.";
      return;
    }
    const q = await res.json();
    const exp = q.minor_unit_exponent;
    $("q-subtotal").textContent = fmtMoney(q.gross_subtotal_minor, q.currency, exp);
    const discRow = $("q-discount-row");
    if (q.discount_minor > 0) {
      discRow.classList.remove("hidden");
      $("q-discount").textContent = `-${fmtMoney(q.discount_minor, q.currency, exp)}`;
    } else {
      discRow.classList.add("hidden");
    }
    $("q-tax-label").textContent = q.reverse_charge_applied
      ? `${q.tax_name} (0% B2B Reverse Charge)`
      : `${q.tax_name} (${q.effective_tax_rate_pct}%)`;
    $("q-tax").textContent = fmtMoney(q.tax_amount_minor, q.currency, exp);
    $("q-total").textContent = fmtMoney(q.total_minor, q.currency, exp);
    $("q-note").textContent = `${q.tax_note} ${q.tax_disclaimer}`;
  } catch {
    $("q-note").textContent = "Unable to load quote right now.";
  }
}

async function onSubmitCheckout(e) {
  e.preventDefault();
  const errBox = $("checkout-error");
  errBox.classList.add("hidden");
  const submitBtn = $("co-submit-btn");
  submitBtn.disabled = true;

  try {
    const res = await fetch("/api/v1/public/subscribe", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": currentIdemKey,
      },
      body: JSON.stringify({
        org_id: $("co-org-id").value.trim(),
        org_name: $("co-org-name").value.trim(),
        contact_email: $("co-email").value.trim(),
        plan_tier: selectedPlanId,
        country_code: $("co-country").value,
        seats: Math.max(1, parseInt($("co-seats").value, 10) || 1),
        billing_cycle: $("co-cycle").value,
        platform: $("co-platform").value,
        customer_tax_id: $("co-tax-id").value.trim() || null,
        is_b2b: Boolean($("co-b2b").checked),
        accepted_terms: Boolean($("co-terms").checked),
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      errBox.textContent = `Request rejected: ${JSON.stringify(data.detail || res.status)}`;
      errBox.classList.remove("hidden");
      return;
    }

    $("checkout-form").classList.add("hidden");
    $("checkout-receipt").classList.remove("hidden");
    $("rcpt-banner").textContent =
      data.mode === "activated_free"
        ? "Free tier activated and synced live with Admin Console!"
        : "Subscription & payment request recorded and synced live with Admin Console (pending confirmation).";

    const details = $("rcpt-details");
    clearNode(details);
    const exp = data.minor_unit_exponent;
    [
      ["Subscription ID", data.subscription_id],
      ["Payment ID", data.payment_id],
      ["Plan / Cycle", `${data.plan_name} (${data.billing_cycle})`],
      ["Platform", data.platform_name],
      ["Country / Currency", `${data.country_code} / ${data.currency}`],
      ["Status", `${data.subscription_status} / ${data.payment_status}`],
      [data.tax_name, `${data.tax_rate_pct}% (${fmtMoney(data.tax_amount_minor, data.currency, exp)})`],
      ["Total", fmtMoney(data.total_minor, data.currency, exp)],
    ].forEach(([label, val]) => {
      const box = el("div");
      box.appendChild(el("div", "muted", label));
      box.appendChild(el("strong", "", val));
      details.appendChild(box);
    });
    $("rcpt-cmd-label").textContent = `${data.platform_name} Quickstart Command`;
    $("rcpt-install-cmd").textContent = data.install_command;
  } catch (err) {
    errBox.textContent = `Network error: ${err.message || err}`;
    errBox.classList.remove("hidden");
  } finally {
    submitBtn.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  setupObservers();
  renderDemo("inversion");
  startDemoLoop();

  document.querySelectorAll(".demo-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const key = tab.getAttribute("data-demo");
      demoIndex = Math.max(0, DEMO_KEYS.indexOf(key));
      renderDemo(key);
    });
  });

  $("demo-toggle-btn").addEventListener("click", (e) => {
    demoPaused = !demoPaused;
    e.currentTarget.textContent = demoPaused ? "Play" : "Pause";
    e.currentTarget.setAttribute("aria-pressed", String(demoPaused));
    if (demoPaused && demoTimer) clearInterval(demoTimer);
    else startDemoLoop();
  });

  document.querySelectorAll(".filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      activeFeatureFilter = pill.getAttribute("data-filter") || "all";
      document.querySelectorAll(".filter-pill").forEach((p) => {
        const active = p === pill;
        p.classList.toggle("is-active", active);
        p.setAttribute("aria-selected", String(active));
      });
      renderFeatures();
    });
  });

  document.querySelectorAll(".os-btn").forEach((btn) => {
    btn.addEventListener("click", () => renderPlatformPanel(btn.getAttribute("data-os") || "macos"));
  });

  $("os-subscribe-cta").addEventListener("click", (e) => openCheckout("team_flat", e.currentTarget));
  $("copy-install-btn").addEventListener("click", (e) =>
    copyText($("os-install-cmd").textContent, e.currentTarget)
  );
  $("copy-launch-btn").addEventListener("click", (e) =>
    copyText($("os-launch-cmd").textContent, e.currentTarget)
  );
  $("rcpt-copy-btn").addEventListener("click", (e) =>
    copyText($("rcpt-install-cmd").textContent, e.currentTarget)
  );

  $("pricing-country").addEventListener("change", (e) => {
    fetchCatalog(e.target.value).catch(() => {});
  });
  $("pricing-platform").addEventListener("change", (e) => {
    renderPlatformPanel(e.target.value);
  });
  $("cycle-monthly").addEventListener("click", () => {
    activeCycle = "monthly";
    $("cycle-monthly").classList.add("is-active");
    $("cycle-monthly").setAttribute("aria-pressed", "true");
    $("cycle-annual").classList.remove("is-active");
    $("cycle-annual").setAttribute("aria-pressed", "false");
    renderPricing();
  });
  $("cycle-annual").addEventListener("click", () => {
    activeCycle = "annual";
    $("cycle-annual").classList.add("is-active");
    $("cycle-annual").setAttribute("aria-pressed", "true");
    $("cycle-monthly").classList.remove("is-active");
    $("cycle-monthly").setAttribute("aria-pressed", "false");
    renderPricing();
  });

  $("checkout-close-btn").addEventListener("click", closeCheckout);
  $("rcpt-done-btn").addEventListener("click", closeCheckout);
  $("checkout-backdrop").addEventListener("click", (e) => {
    if (e.target === $("checkout-backdrop")) closeCheckout();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("checkout-backdrop").classList.contains("hidden")) {
      closeCheckout();
    }
  });

  ["co-country", "co-platform", "co-seats", "co-cycle", "co-tax-id", "co-b2b"].forEach((id) => {
    const node = $(id);
    const evt = node.tagName === "SELECT" || node.type === "checkbox" ? "change" : "input";
    node.addEventListener(evt, refreshCheckoutQuote);
  });
  $("checkout-form").addEventListener("submit", onSubmitCheckout);

  fetchCatalog("US").catch(() => {
    $("pricing-tax-strip").textContent = "Unable to load live pricing catalog. Refresh to retry.";
  });
});
