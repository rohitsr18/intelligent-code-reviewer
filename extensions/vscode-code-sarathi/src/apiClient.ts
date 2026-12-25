import type { ReviewFinding } from "./diagnostics.ts";

export interface ReviewResponsePayload {
  review_id?: string;
  status?: string;
  redactions_count?: number;
  risk_score?: number;
  is_safe_prompt?: boolean;
  flags?: string[];
  analysis?: {
    overall_score?: number;
    verdict?: string;
    summary?: string;
    model_used?: string;
    is_fallback?: boolean;
    findings?: ReviewFinding[];
  };
}

export interface SastResponsePayload {
  language?: string;
  total_findings?: number;
  findings?: ReviewFinding[];
}

export function validateServerUrl(rawUrl: string): string {
  const trimmed = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("Code Sarathi server URL is empty.");
  }
  const parsed = new URL(trimmed);
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded credentials.");
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol === "https:") {
    return trimmed;
  }
  if (parsed.protocol === "http:" && isLoopback) {
    return trimmed;
  }
  throw new Error("Remote Code Sarathi servers must use https:// (http:// allowed only for localhost/127.0.0.1).");
}

export interface RequestOptions {
  serverUrl: string;
  token?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

async function postJson<T>(
  path: string,
  body: Record<string, unknown>,
  opts: RequestOptions
): Promise<T> {
  const baseUrl = validateServerUrl(opts.serverUrl);
  const timeoutMs = opts.timeoutMs ?? 30000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (opts.signal) {
    if (opts.signal.aborted) {
      clearTimeout(timer);
      controller.abort();
    } else {
      opts.signal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (opts.token && opts.token.trim()) {
    headers.Authorization = `Bearer ${opts.token.trim()}`;
  }

  const doFetch = opts.fetchImpl || fetch;
  try {
    const resp = await doFetch(`${baseUrl}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!resp.ok) {
      const errData = (await resp.json().catch(() => ({}))) as { detail?: unknown };
      const detail =
        typeof errData.detail === "string" ? errData.detail : `HTTP ${resp.status}`;
      throw new Error(`Code Sarathi returned ${detail}`);
    }
    return (await resp.json()) as T;
  } finally {
    clearTimeout(timer);
    if (opts.signal) {
      opts.signal.removeEventListener("abort", onExternalAbort);
    }
  }
}

export async function runFastSastScan(
  payload: { code: string; language: string; filename?: string },
  opts: RequestOptions
): Promise<SastResponsePayload> {
  return postJson<SastResponsePayload>("/api/v1/review/scan-sast", payload, opts);
}

export async function submitFullReview(
  payload: {
    code: string;
    language: string;
    filename?: string;
    min_severity?: string;
    repo_name?: string;
  },
  opts: RequestOptions
): Promise<ReviewResponsePayload> {
  return postJson<ReviewResponsePayload>("/api/v1/review/submit", payload, opts);
}

export async function planAutoFix(
  payload: { review_id: string; file_contents: Record<string, string> },
  opts: RequestOptions
): Promise<{ status?: string; branch_name?: string; patches?: Array<{ file_path: string; unified_diff: string }>; skipped_findings?: Array<{ title: string; reason: string }> }> {
  return postJson("/api/v1/autofix/plan", payload, opts);
}
