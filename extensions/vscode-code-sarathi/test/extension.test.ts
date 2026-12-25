import assert from "node:assert/strict";
import test from "node:test";
import { validateServerUrl, runFastSastScan, submitFullReview } from "../src/apiClient.ts";
import {
  buildDiagnosticSpecs,
  isStrictlyVerifiedFix,
  mapSeverity,
  meetsMinSeverity,
  normalizeLanguageId,
} from "../src/diagnostics.ts";

test("validateServerUrl enforces HTTPS except loopback", () => {
  assert.equal(validateServerUrl("https://reviewer.example.com/"), "https://reviewer.example.com");
  assert.equal(validateServerUrl("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
  assert.equal(validateServerUrl("http://localhost:8080"), "http://localhost:8080");
  assert.throws(() => validateServerUrl("http://reviewer.example.com"));
  assert.throws(() => validateServerUrl("https://user:pass@reviewer.example.com"));
  assert.throws(() => validateServerUrl(""));
});

test("diagnostics severity mapping, floor filtering, and strict Quick Fix gating", () => {
  assert.equal(mapSeverity("critical"), "error");
  assert.equal(mapSeverity("high"), "error");
  assert.equal(mapSeverity("medium"), "warning");
  assert.equal(mapSeverity("low"), "information");
  assert.equal(mapSeverity("info"), "hint");
  assert.equal(meetsMinSeverity("low", "medium"), false);
  assert.equal(meetsMinSeverity("high", "medium"), true);
  assert.equal(normalizeLanguageId("typescriptreact"), "typescript");
  assert.equal(normalizeLanguageId("shellscript"), "bash");

  const verifiedFinding = {
    severity: "critical",
    title: "Unsafe eval",
    description: "Use literal_eval",
    line_start: 3,
    line_end: 3,
    rule_id: "SEC-001",
    suggested_fix: "ast.literal_eval(x)",
    is_fix_valid: true,
    validation_method: "ast",
  };
  const heuristicFinding = {
    severity: "medium",
    title: "Unverified fix",
    description: "Check manually",
    line_start: 5,
    suggested_fix: "safe()",
    is_fix_valid: true,
    validation_method: "heuristic_delimiters",
  };
  assert.equal(isStrictlyVerifiedFix(verifiedFinding), true);
  assert.equal(isStrictlyVerifiedFix(heuristicFinding), false);

  const specs = buildDiagnosticSpecs([verifiedFinding, heuristicFinding], {
    lineCount: 10,
    minSeverity: "medium",
  });
  assert.equal(specs.length, 2);
  assert.equal(specs[0].startLine, 2);
  assert.equal(specs[0].quickFix?.isVerified, true);
  assert.equal(specs[1].quickFix?.isVerified, false);
  assert.match(specs[1].quickFix?.title || "", /unverified/i);
});

test("apiClient sends Bearer auth header and surfaces HTTP errors", async () => {
  let capturedAuth = "";
  let capturedPath = "";
  const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
    capturedPath = new URL(String(url)).pathname;
    const hdrs = (init?.headers || {}) as Record<string, string>;
    capturedAuth = hdrs.Authorization || "";
    return new Response(JSON.stringify({ total_findings: 0, findings: [] }), { status: 200 });
  }) as typeof fetch;

  const sast = await runFastSastScan(
    { code: "x = 1", language: "python", filename: "a.py" },
    { serverUrl: "https://reviewer.example.com", token: "tok-123", fetchImpl: mockFetch }
  );
  assert.equal(sast.total_findings, 0);
  assert.equal(capturedPath, "/api/v1/review/scan-sast");
  assert.equal(capturedAuth, "Bearer tok-123");

  const failFetch = (async () =>
    new Response(JSON.stringify({ detail: "Unauthorized" }), { status: 401 })) as typeof fetch;
  await assert.rejects(
    () =>
      submitFullReview(
        { code: "x = 1", language: "python" },
        { serverUrl: "https://reviewer.example.com", fetchImpl: failFetch }
      ),
    /Unauthorized/
  );
});
