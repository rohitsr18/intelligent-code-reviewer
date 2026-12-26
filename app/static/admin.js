/* Code Sarathi Admin Console — Strict CSP, zero innerHTML, Role.ADMIN gated */
"use strict";

const ADMIN_REFRESH_MS = 15000;
let refreshTimer = null;
let taxProfilesByCode = {};
let sellerCountry = "US";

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
  const divisor = 10 ** exp;
  const amount = (Number(minor) || 0) / divisor;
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

function showMsg(id, msg) {
  const box = $(id);
  if (!box) return;
  box.textContent = msg;
  box.classList.remove("hidden");
}

function hideMsg(id) {
  const box = $(id);
  if (!box) return;
  box.classList.add("hidden");
  box.textContent = "";
}

function getProfile(code) {
  return taxProfilesByCode[code] || taxProfilesByCode[sellerCountry] || null;
}

function parseMajorToMinor(rawVal, exponent) {
  const trimmed = String(rawVal || "").trim();
  const parsed = Number(trimmed);
  if (!trimmed || !Number.isFinite(parsed) || parsed < 0) return null;
  const factor = 10 ** (Number.isInteger(exponent) ? exponent : 2);
  return Math.round(parsed * factor);
}

function parseOverrideBps(rawVal) {
  const trimmed = String(rawVal || "").trim();
  if (!trimmed) return { valid: true, bps: null };
  const pct = Number(trimmed);
  if (!Number.isFinite(pct) || pct < 0 || pct > 50) return { valid: false, bps: null };
  return { valid: true, bps: Math.round(pct * 100) };
}

function renderKpis(containerId, items) {
  const grid = $(containerId);
  clearNode(grid);
  items.forEach(([label, val, tone]) => {
    const card = el("div", `kpi-card${tone ? ` kpi-${tone}` : ""}`);
    card.appendChild(el("div", "hint-text", label));
    card.appendChild(el("div", "kpi-value", String(val)));
    grid.appendChild(card);
  });
}

function renderCurrencyBreakdown(totalsByCurrency) {
  const grid = $("currency-breakdown");
  clearNode(grid);
  const entries = Object.values(totalsByCurrency || {});
  if (!entries.length) return;
  entries.sort((a, b) => String(a.currency).localeCompare(String(b.currency)));
  entries.forEach((entry) => {
    const exp = Number.isInteger(entry.minor_unit_exponent) ? entry.minor_unit_exponent : 2;
    const card = el("div", "kpi-card");
    card.appendChild(el("div", "hint-text", `${entry.currency} Totals (${entry.subscriptions_active} active)`));
    card.appendChild(
      el("div", "kpi-value", fmtMoney(entry.mrr_total_minor, entry.currency, exp))
    );
    card.appendChild(
      el(
        "div",
        "hint-text",
        `Net MRR ${fmtMoney(entry.mrr_subtotal_minor, entry.currency, exp)} + Tax ${fmtMoney(entry.mrr_tax_minor, entry.currency, exp)}`
      )
    );
    card.appendChild(
      el(
        "div",
        "hint-text",
        `Collected ${fmtMoney(entry.collected_total_minor, entry.currency, exp)} (Tax ${fmtMoney(entry.collected_tax_minor, entry.currency, exp)})`
      )
    );
    grid.appendChild(card);
  });
}

function populateCountrySelect(selectId, profiles, defaultCode) {
  const sel = $(selectId);
  if (!sel) return;
  const current = sel.value || defaultCode;
  clearNode(sel);
  profiles.forEach((p) => {
    const opt = el(
      "option",
      "",
      `${p.country_name} (${p.currency} — ${p.tax_name} ${p.tax_rate_pct}%)`
    );
    opt.value = p.country_code;
    sel.appendChild(opt);
  });
  sel.value = taxProfilesByCode[current] ? current : (profiles[0] ? profiles[0].country_code : "US");
}

function syncFormLabels(prefix) {
  const sel = $(`${prefix}-country-code`);
  const profile = sel ? getProfile(sel.value) : null;
  if (!profile) return;
  const curBadge = $(`${prefix}-currency-badge`);
  if (curBadge) curBadge.textContent = `Currency: ${profile.currency} (${profile.tax_name} ${profile.tax_rate_pct}%)`;
  const amtLabel = $(`${prefix}-amount-label`);
  if (amtLabel) {
    amtLabel.textContent = prefix === "sub"
      ? `Monthly Subtotal (${profile.currency}, Pre-Tax)`
      : `Subtotal Amount (${profile.currency}, Pre-Tax)`;
  }
  const taxIdLabel = $(`${prefix}-tax-id-label`);
  if (taxIdLabel) taxIdLabel.textContent = `${profile.tax_id_label} (optional)`;
}

async function refreshTaxPreview(prefix) {
  syncFormLabels(prefix);
  const preview = $(`${prefix}-tax-preview`);
  const sel = $(`${prefix}-country-code`);
  if (!preview || !sel) return;
  const profile = getProfile(sel.value);
  if (!profile) return;

  const minor = parseMajorToMinor($(`${prefix}-amount-major`).value, profile.minor_unit_exponent);
  const ov = parseOverrideBps($(`${prefix}-tax-override`).value);
  if (minor === null) {
    preview.textContent = "Enter a valid non-negative subtotal amount.";
    return;
  }
  if (!ov.valid) {
    preview.textContent = "Tax override must be between 0% and 50%.";
    return;
  }

  try {
    const res = await fetch("/api/v1/admin/tax-quote", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        country_code: profile.country_code,
        subtotal_minor: minor,
        customer_tax_id: $(`${prefix}-tax-id`).value.trim() || null,
        is_b2b: Boolean($(`${prefix}-is-b2b`).checked),
        tax_rate_override_bps: ov.bps,
      }),
    });
    if (!res.ok) {
      preview.textContent = "Unable to calculate tax preview (check Tax ID / inputs).";
      return;
    }
    const q = await res.json();
    const exp = q.minor_unit_exponent;
    const rcTag = q.reverse_charge_applied ? " [B2B Reverse Charge]" : "";
    preview.textContent =
      `${fmtMoney(q.subtotal_minor, q.currency, exp)} + ${q.tax_name} ${q.effective_tax_rate_pct}% ` +
      `(${fmtMoney(q.tax_amount_minor, q.currency, exp)}) = ${fmtMoney(q.total_minor, q.currency, exp)}${rcTag}`;
  } catch {
    preview.textContent = "Tax preview unavailable.";
  }
}

async function loadTaxProfiles() {
  if (Object.keys(taxProfilesByCode).length > 0) return;
  const res = await fetch("/api/v1/admin/tax-profiles");
  if (!res.ok) return;
  const data = await res.json();
  sellerCountry = data.seller_country || "US";
  const profiles = Array.isArray(data.profiles) ? data.profiles : [];
  taxProfilesByCode = {};
  profiles.forEach((p) => {
    taxProfilesByCode[p.country_code] = p;
  });
  if (data.disclaimer && $("tax-disclaimer-note")) {
    $("tax-disclaimer-note").textContent = data.disclaimer;
  }
  populateCountrySelect("sub-country-code", profiles, sellerCountry);
  populateCountrySelect("pay-country-code", profiles, sellerCountry);
  await Promise.all([refreshTaxPreview("sub"), refreshTaxPreview("pay")]);
}

function renderAlerts(alerts) {
  const feed = $("alerts-feed");
  clearNode(feed);
  $("active-alerts-count").textContent = String(alerts.length);
  if (!alerts.length) {
    feed.appendChild(el("div", "alert alert-ok", "All systems nominal — zero active alerts."));
    return;
  }
  alerts.forEach((a) => {
    const sevClass = a.severity === "critical" ? "alert-danger" : a.severity === "warning" ? "alert-warn" : "alert-info";
    const row = el("div", `alert ${sevClass} alert-row`);
    const textWrap = el("div");
    textWrap.appendChild(el("strong", "", `[${String(a.severity || "").toUpperCase()}] ${a.title}`));
    textWrap.appendChild(el("p", "hint-text", `${a.message} (${a.status})`));
    row.appendChild(textWrap);

    const actions = el("div", "meta-chips");
    if (a.status === "active") {
      const ackBtn = el("button", "btn btn-sm", "Acknowledge");
      ackBtn.type = "button";
      ackBtn.addEventListener("click", () => alertAction(a.alert_id, "acknowledge"));
      actions.appendChild(ackBtn);
    }
    const resBtn = el("button", "btn btn-sm btn-primary", "Resolve");
    resBtn.type = "button";
    resBtn.addEventListener("click", () => alertAction(a.alert_id, "resolve"));
    actions.appendChild(resBtn);
    row.appendChild(actions);
    feed.appendChild(row);
  });
}

async function alertAction(alertId, action) {
  hideMsg("admin-error-banner");
  try {
    const res = await fetch(`/api/v1/admin/alerts/${encodeURIComponent(alertId)}/${action}`, {
      method: "POST",
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    showMsg("admin-status-banner", `Alert ${alertId} ${action}d.`);
    await loadAll();
  } catch (err) {
    showMsg("admin-error-banner", `Alert update failed: ${err.message || err}`);
  }
}

function renderSlowEndpoints(rows) {
  const tbody = $("slow-endpoints-body");
  clearNode(tbody);
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", "hint-text", "No requests recorded in this window yet.");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  rows.forEach((r) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", r.endpoint));
    tr.appendChild(el("td", "", r.count));
    tr.appendChild(el("td", "", r.errors_5xx));
    tr.appendChild(el("td", "", `${r.avg_latency_ms} ms`));
    tr.appendChild(el("td", "", `${r.p95_latency_ms} ms`));
    tbody.appendChild(tr);
  });
}

function renderSubscriptions(subs) {
  const tbody = $("subs-table-body");
  clearNode(tbody);
  if (!subs.length) {
    const tr = el("tr");
    const td = el("td", "hint-text", "No subscriptions yet.");
    td.colSpan = 11;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  subs.forEach((s) => {
    const exp = Number.isInteger(s.minor_unit_exponent) ? s.minor_unit_exponent : 2;
    const taxLabel = s.reverse_charge_applied
      ? `${s.tax_name} 0% (RC)`
      : `${s.tax_name} ${s.tax_rate_pct}% (${fmtMoney(s.tax_amount_minor, s.currency, exp)})`;
    const tr = el("tr");
    tr.appendChild(el("td", "", s.subscription_id));
    tr.appendChild(el("td", "", `${s.org_name} (${s.org_id})`));
    tr.appendChild(el("td", "", s.platform || "web"));
    tr.appendChild(el("td", "", `${s.country_code} / ${s.currency}`));
    tr.appendChild(el("td", "", s.plan_tier));
    tr.appendChild(el("td", "", s.status));
    tr.appendChild(el("td", "", fmtMoney(s.subtotal_minor ?? s.monthly_amount_cents, s.currency, exp)));
    tr.appendChild(el("td", "", taxLabel));
    tr.appendChild(el("td", "", fmtMoney(s.total_with_tax_minor ?? s.monthly_amount_cents, s.currency, exp)));
    tr.appendChild(el("td", "", s.seats));
    const tdAct = el("td");
    if (s.status !== "canceled") {
      const btn = el("button", "btn btn-sm btn-danger", "Cancel");
      btn.type = "button";
      btn.addEventListener("click", () => updateSubStatus(s.subscription_id, "canceled"));
      tdAct.appendChild(btn);
    }
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

async function updateSubStatus(subId, nextStatus) {
  hideMsg("admin-error-banner");
  try {
    const res = await fetch(`/api/v1/admin/subscriptions/${encodeURIComponent(subId)}/status`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: nextStatus }),
    });
    if (!res.ok) {
      showMsg("admin-error-banner", `Failed to update subscription: HTTP ${res.status}`);
      return;
    }
    showMsg("admin-status-banner", `Subscription ${subId} set to ${nextStatus}.`);
    await loadAll();
  } catch (err) {
    showMsg("admin-error-banner", `Failed to update subscription: ${err.message || err}`);
  }
}

function renderPayments(payments) {
  const tbody = $("payments-table-body");
  clearNode(tbody);
  if (!payments.length) {
    const tr = el("tr");
    const td = el("td", "hint-text", "No payments recorded yet.");
    td.colSpan = 9;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  payments.forEach((p) => {
    const exp = Number.isInteger(p.minor_unit_exponent) ? p.minor_unit_exponent : 2;
    const taxLabel = p.reverse_charge_applied
      ? `${p.tax_name} 0% (RC)`
      : `${p.tax_name} ${p.tax_rate_pct}% (${fmtMoney(p.tax_amount_minor, p.currency, exp)})`;
    const tr = el("tr");
    tr.appendChild(el("td", "", p.payment_id));
    tr.appendChild(el("td", "", p.org_id));
    tr.appendChild(el("td", "", `${p.country_code} / ${p.currency}`));
    tr.appendChild(el("td", "", fmtMoney(p.subtotal_minor ?? p.amount_cents, p.currency, exp)));
    tr.appendChild(el("td", "", taxLabel));
    tr.appendChild(el("td", "", fmtMoney(p.total_minor ?? p.amount_cents, p.currency, exp)));
    tr.appendChild(el("td", "", p.status));
    tr.appendChild(el("td", "", p.provider));
    tr.appendChild(el("td", "", p.recorded_at ? new Date(p.recorded_at).toLocaleString() : ""));
    tbody.appendChild(tr);
  });
}

function renderAudit(logs) {
  const tbody = $("audit-table-body");
  clearNode(tbody);
  if (!logs.length) {
    const tr = el("tr");
    const td = el("td", "hint-text", "No admin audit entries yet.");
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  logs.forEach((entry) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", entry.timestamp ? new Date(entry.timestamp).toLocaleString() : ""));
    tr.appendChild(el("td", "", entry.actor_email));
    tr.appendChild(el("td", "", entry.action));
    tr.appendChild(el("td", "", entry.target));
    tbody.appendChild(tr);
  });
}

async function loadAll() {
  const win = $("perf-window-select") ? $("perf-window-select").value : "300";
  hideMsg("admin-error-banner");
  try {
    const ovRes = await fetch(`/api/v1/admin/overview?window_seconds=${encodeURIComponent(win)}`);
    if (ovRes.status === 403 || ovRes.status === 401) {
      $("admin-dashboard").classList.add("hidden");
      $("admin-forbidden").classList.remove("hidden");
      stopAutoRefresh();
      return;
    }
    if (!ovRes.ok) throw new Error(`HTTP ${ovRes.status}`);
    const ov = await ovRes.json();

    $("admin-forbidden").classList.add("hidden");
    $("admin-dashboard").classList.remove("hidden");
    const badge = $("admin-identity-badge");
    badge.textContent = `${ov.admin_email} (admin)`;
    badge.classList.remove("hidden");

    const modeBadge = $("payments-mode-badge");
    modeBadge.textContent = ov.config && ov.config.payments_enabled
      ? "Stripe Webhook Active (PCI-Safe)"
      : "Manual / Enterprise Invoicing (PCI-Safe)";

    await loadTaxProfiles();

    const p = ov.performance || {};
    renderKpis("perf-kpis", [
      ["Availability", `${p.availability_pct ?? 100}%`, (p.error_rate_pct || 0) >= 5 ? "danger" : "ok"],
      ["Requests / min", p.requests_per_min ?? 0, ""],
      ["5xx Error Rate", `${p.error_rate_pct ?? 0}%`, (p.error_rate_pct || 0) >= 5 ? "danger" : ""],
      ["P50 Latency", `${p.p50_latency_ms ?? 0} ms`, ""],
      ["P95 Latency", `${p.p95_latency_ms ?? 0} ms`, (p.p95_latency_ms || 0) >= 2000 ? "warn" : ""],
      ["P99 Latency", `${p.p99_latency_ms ?? 0} ms`, ""],
      ["Uptime", `${p.uptime_seconds ?? 0} s`, ""],
    ]);
    renderSlowEndpoints(p.top_slow_endpoints || []);

    const b = ov.billing || {};
    const exp = Number.isInteger(b.minor_unit_exponent) ? b.minor_unit_exponent : 2;
    const scopeLabel = b.multi_currency ? ` (${b.currency} primary)` : "";
    renderKpis("billing-kpis", [
      [`MRR Net${scopeLabel}`, fmtMoney(b.mrr_cents, b.currency, exp), "ok"],
      [`MRR Tax${scopeLabel}`, fmtMoney(b.mrr_tax_minor, b.currency, exp), ""],
      [`MRR Total${scopeLabel}`, fmtMoney(b.mrr_total_minor, b.currency, exp), ""],
      [`Collected${scopeLabel}`, fmtMoney(b.collected_revenue_cents, b.currency, exp), ""],
      ["Active Subs", b.subscriptions_active ?? 0, ""],
      ["Past Due", b.subscriptions_past_due ?? 0, (b.subscriptions_past_due || 0) > 0 ? "warn" : ""],
      ["Failed Payments", b.payments_failed ?? 0, (b.payments_failed || 0) > 0 ? "danger" : ""],
    ]);
    renderCurrencyBreakdown(b.totals_by_currency || {});

    renderAlerts(ov.active_alerts || []);
    renderAudit(ov.recent_audit || []);

    const [subsRes, payRes] = await Promise.all([
      fetch("/api/v1/admin/subscriptions"),
      fetch("/api/v1/admin/payments?limit=50"),
    ]);
    if (subsRes.ok) renderSubscriptions(await subsRes.json());
    if (payRes.ok) renderPayments(await payRes.json());
  } catch (err) {
    showMsg("admin-error-banner", `Failed to refresh admin console: ${err.message || err}`);
  }
}

async function onCreateSubscription(e) {
  e.preventDefault();
  hideMsg("admin-error-banner");
  const countryCode = $("sub-country-code").value || sellerCountry;
  const profile = getProfile(countryCode);
  const exp = profile ? profile.minor_unit_exponent : 2;
  const minor = parseMajorToMinor($("sub-amount-major").value, exp);
  if (minor === null) {
    showMsg("admin-error-banner", "Monthly amount must be a valid non-negative number.");
    return;
  }
  const ov = parseOverrideBps($("sub-tax-override").value);
  if (!ov.valid) {
    showMsg("admin-error-banner", "Tax override must be between 0% and 50%.");
    return;
  }
  const rawSeats = $("sub-seats").value.trim();
  const seats = Number(rawSeats);
  if (!rawSeats || !Number.isInteger(seats) || seats < 1) {
    showMsg("admin-error-banner", "Seats must be a positive whole number.");
    return;
  }
  try {
    const res = await fetch("/api/v1/admin/subscriptions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        org_id: $("sub-org-id").value.trim(),
        org_name: $("sub-org-name").value.trim(),
        country_code: countryCode,
        plan_tier: $("sub-plan-tier").value,
        monthly_amount_cents: minor,
        customer_tax_id: $("sub-tax-id").value.trim() || null,
        is_b2b: Boolean($("sub-is-b2b").checked),
        tax_rate_override_bps: ov.bps,
        seats,
        masked_payment_method: $("sub-masked-pm").value.trim() || null,
      }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      showMsg("admin-error-banner", `Subscription rejected: ${JSON.stringify(d.detail || res.status)}`);
      return;
    }
    showMsg("admin-status-banner", "Subscription added with country currency and tax calculation.");
    e.target.reset();
    $("sub-country-code").value = countryCode;
    await loadAll();
    await refreshTaxPreview("sub");
  } catch (err) {
    showMsg("admin-error-banner", `Subscription request failed: ${err.message || err}`);
  }
}

async function onRecordPayment(e) {
  e.preventDefault();
  hideMsg("admin-error-banner");
  const countryCode = $("pay-country-code").value || sellerCountry;
  const profile = getProfile(countryCode);
  const exp = profile ? profile.minor_unit_exponent : 2;
  const minor = parseMajorToMinor($("pay-amount-major").value, exp);
  if (minor === null) {
    showMsg("admin-error-banner", "Payment amount must be a valid non-negative number.");
    return;
  }
  const ov = parseOverrideBps($("pay-tax-override").value);
  if (!ov.valid) {
    showMsg("admin-error-banner", "Tax override must be between 0% and 50%.");
    return;
  }
  try {
    const res = await fetch("/api/v1/admin/payments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        org_id: $("pay-org-id").value.trim(),
        country_code: countryCode,
        amount_cents: minor,
        status: $("pay-status").value,
        customer_tax_id: $("pay-tax-id").value.trim() || null,
        is_b2b: Boolean($("pay-is-b2b").checked),
        tax_rate_override_bps: ov.bps,
        external_invoice_id: $("pay-invoice-id").value.trim() || null,
      }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      showMsg("admin-error-banner", `Payment rejected: ${JSON.stringify(d.detail || res.status)}`);
      return;
    }
    showMsg("admin-status-banner", "Payment recorded with country currency and tax calculation.");
    e.target.reset();
    $("pay-country-code").value = countryCode;
    await loadAll();
    await refreshTaxPreview("pay");
  } catch (err) {
    showMsg("admin-error-banner", `Payment request failed: ${err.message || err}`);
  }
}

function wireTaxPreview(prefix) {
  ["country-code", "amount-major", "tax-id", "tax-override", "is-b2b"].forEach((suffix) => {
    const node = $(`${prefix}-${suffix}`);
    if (!node) return;
    const evt = node.type === "checkbox" || node.tagName === "SELECT" ? "change" : "input";
    node.addEventListener(evt, () => refreshTaxPreview(prefix));
  });
}

function startAutoRefresh() {
  stopAutoRefresh();
  refreshTimer = setInterval(loadAll, ADMIN_REFRESH_MS);
}

function stopAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("admin-refresh-btn").addEventListener("click", loadAll);
  $("perf-window-select").addEventListener("change", loadAll);
  $("create-sub-form").addEventListener("submit", onCreateSubscription);
  $("record-pay-form").addEventListener("submit", onRecordPayment);
  wireTaxPreview("sub");
  wireTaxPreview("pay");
  $("auto-refresh-toggle").addEventListener("change", (e) => {
    if (e.target.checked) startAutoRefresh();
    else stopAutoRefresh();
  });
  loadAll();
  startAutoRefresh();
});
