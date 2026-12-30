const DEFAULT_LOCAL_SERVER = "http://127.0.0.1:8080";

export function isDesktopRuntime() {
  return typeof window !== "undefined" && Boolean(window.codeclapDesktop);
}

export function getBridge() {
  return isDesktopRuntime() ? window.codeclapDesktop : null;
}

export function isValidServerUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    const h = (u.hostname || "").toLowerCase();
    if (u.protocol === "https:") return true;
    return u.protocol === "http:" && (h === "127.0.0.1" || h === "localhost");
  } catch {
    return false;
  }
}

export function normalizeServerUrl(raw) {
  const cleaned = String(raw || "").trim().replace(/\/+$/, "");
  if (!cleaned) {
    if (typeof window !== "undefined" && /^https?:/.test(window.location.origin)) {
      return window.location.origin;
    }
    return DEFAULT_LOCAL_SERVER;
  }
  return cleaned;
}

export async function apiRequest(serverUrl, path, { method = "GET", body, token } = {}) {
  const base = normalizeServerUrl(serverUrl);
  if (!isValidServerUrl(base)) {
    throw new Error("Server URL must use https:// outside localhost.");
  }
  const headers = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${base}${path}`, {
    method,
    headers,
    body: payload,
    credentials: token ? "omit" : "same-origin",
  });
  const contentType = res.headers.get("content-type") || "";
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    if (contentType.includes("application/json")) {
      try {
        const err = await res.json();
        const detail = err?.detail;
        if (typeof detail === "string") message = detail;
        else if (detail && typeof detail.message === "string") message = detail.message;
        else if (Array.isArray(detail) && detail[0]?.msg) message = detail[0].msg;
      } catch {
        // Keep generic status code message.
      }
    }
    const error = new Error(message);
    error.status = res.status;
    throw error;
  }
  if (contentType.includes("application/json")) return res.json();
  return res.text();
}

export async function apiDownloadBlob(serverUrl, path, token) {
  const base = normalizeServerUrl(serverUrl);
  if (!isValidServerUrl(base)) {
    throw new Error("Server URL must use https:// outside localhost.");
  }
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${base}${path}`, {
    method: "GET",
    headers,
    credentials: token ? "omit" : "same-origin",
  });
  if (!res.ok) {
    const err = new Error(`Export failed (HTTP ${res.status}).`);
    err.status = res.status;
    throw err;
  }
  return {
    blob: await res.blob(),
    sha256: res.headers.get("x-content-sha256") || "",
  };
}

export function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const SAMPLE_WORKSPACE_FILES = [
  {
    path: "service/payments.py",
    name: "payments.py",
    type: "file",
    size: 462,
    content: [
      'import httpx',
      '',
      'def charge_invoice(url: str, amount_cents: int) -> dict:',
      '    if amount_cents <= 0:',
      '        raise ValueError("amount must be positive")',
      '    resp = httpx.post(url, json={"amount": amount_cents})',
      '    return resp.json()',
      '',
      'def legacy_helper(items):',
      '    total = 0',
      '    for item in items:',
      '        if item.get("active"):',
      '            total += item.get("price", 0)',
      '    return total',
    ].join("\n"),
  },
  {
    path: "infra/cloud_run.tf",
    name: "cloud_run.tf",
    type: "file",
    size: 294,
    content: [
      'resource "google_cloud_run_v2_service_iam_member" "invoker" {',
      '  location = "us-central1"',
      '  name     = "billing-api"',
      '  role     = "roles/run.invoker"',
      '  member   = "serviceAccount:gateway@project.iam.gserviceaccount.com"',
      '}',
    ].join("\n"),
  },
  {
    path: "requirements.txt",
    name: "requirements.txt",
    type: "file",
    size: 112,
    content: [
      "fastapi>=0.110.0,<1.0.0",
      "pydantic>=2.6.0,<3.0.0",
      "httpx>=0.27.0,<1.0.0",
      "cryptography>=42.0.4,<51.0.0",
    ].join("\n"),
  },
];
