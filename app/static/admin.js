/* Code Sarathi Admin Console — Strict CSP, zero innerHTML, Role.ADMIN gated */
"use strict";

const ADMIN_REFRESH_MS = 15000;
let refreshTimer = null;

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

function fmtMoney(cents, currency = "USD") {
  const amount = (Number(cents) || 0) / 100;
  try {
    return new Intl.NumberFormat(undefined, { style: "currency", currency }).format(amount);
  } catch {
    return `${currency} ${amount.toFixed(2)}`;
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
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  subs.forEach((s) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", s.subscription_id));
    tr.appendChild(el("td", "", `${s.org_name} (${s.org_id})`));
    tr.appendChild(el("td", "", s.plan_tier));
    tr.appendChild(el("td", "", s.status));
    tr.appendChild(el("td", "", fmtMoney(s.monthly_amount_cents, s.currency)));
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
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  payments.forEach((p) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", p.payment_id));
    tr.appendChild(el("td", "", p.org_id));
    tr.appendChild(el("td", "", fmtMoney(p.amount_cents, p.currency)));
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
    renderKpis("billing-kpis", [
      ["MRR", fmtMoney(b.mrr_cents, b.currency), "ok"],
      ["ARR", fmtMoney(b.arr_cents, b.currency), ""],
      ["Collected", fmtMoney(b.collected_revenue_cents, b.currency), ""],
      ["Active Subs", b.subscriptions_active ?? 0, ""],
      ["Past Due", b.subscriptions_past_due ?? 0, (b.subscriptions_past_due || 0) > 0 ? "warn" : ""],
      ["Failed Payments", b.payments_failed ?? 0, (b.payments_failed || 0) > 0 ? "danger" : ""],
    ]);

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
  const rawAmt = $("sub-amount-usd").value.trim();
  const parsedAmt = Number(rawAmt);
  if (!rawAmt || !Number.isFinite(parsedAmt) || parsedAmt < 0) {
    showMsg("admin-error-banner", "Monthly amount must be a valid non-negative number.");
    return;
  }
  const cents = Math.round(parsedAmt * 100);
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
        plan_tier: $("sub-plan-tier").value,
        monthly_amount_cents: cents,
        seats,
        masked_payment_method: $("sub-masked-pm").value.trim() || null,
      }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      showMsg("admin-error-banner", `Subscription rejected: ${JSON.stringify(d.detail || res.status)}`);
      return;
    }
    showMsg("admin-status-banner", "Subscription added.");
    e.target.reset();
    await loadAll();
  } catch (err) {
    showMsg("admin-error-banner", `Subscription request failed: ${err.message || err}`);
  }
}

async function onRecordPayment(e) {
  e.preventDefault();
  hideMsg("admin-error-banner");
  const rawAmt = $("pay-amount-usd").value.trim();
  const parsedAmt = Number(rawAmt);
  if (!rawAmt || !Number.isFinite(parsedAmt) || parsedAmt < 0) {
    showMsg("admin-error-banner", "Payment amount must be a valid non-negative number.");
    return;
  }
  const cents = Math.round(parsedAmt * 100);
  try {
    const res = await fetch("/api/v1/admin/payments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        org_id: $("pay-org-id").value.trim(),
        amount_cents: cents,
        status: $("pay-status").value,
        external_invoice_id: $("pay-invoice-id").value.trim() || null,
      }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      showMsg("admin-error-banner", `Payment rejected: ${JSON.stringify(d.detail || res.status)}`);
      return;
    }
    showMsg("admin-status-banner", "Payment recorded.");
    e.target.reset();
    await loadAll();
  } catch (err) {
    showMsg("admin-error-banner", `Payment request failed: ${err.message || err}`);
  }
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
  $("auto-refresh-toggle").addEventListener("change", (e) => {
    if (e.target.checked) startAutoRefresh();
    else stopAutoRefresh();
  });
  loadAll();
  startAutoRefresh();
});
