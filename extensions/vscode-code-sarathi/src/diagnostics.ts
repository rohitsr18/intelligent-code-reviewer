export interface ReviewFinding {
  category?: string;
  severity?: string;
  title?: string;
  description?: string;
  line_start?: number | null;
  line_end?: number | null;
  line_number?: number | null;
  suggested_fix?: string | null;
  rule_id?: string | null;
  is_fix_valid?: boolean;
  validation_method?: string | null;
  syntax_confidence?: number | null;
  impact?: string | null;
}

export interface DiagnosticSpec {
  startLine: number;
  endLine: number;
  severity: "error" | "warning" | "information" | "hint";
  message: string;
  code: string;
  source: string;
  quickFix: QuickFixSpec | null;
}

export interface QuickFixSpec {
  title: string;
  replacement: string;
  startLine: number;
  endLine: number;
  isVerified: boolean;
}

const SEVERITY_RANK: Record<string, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const STRICT_VERIFIED_METHODS = new Set(["ast", "json"]);

export function mapSeverity(raw?: string): "error" | "warning" | "information" | "hint" {
  const sev = String(raw || "info").trim().toLowerCase();
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  if (sev === "low") return "information";
  return "hint";
}

export function meetsMinSeverity(raw?: string, minSeverity = "low"): boolean {
  const sevRank = SEVERITY_RANK[String(raw || "info").trim().toLowerCase()] ?? 0;
  const floorRank = SEVERITY_RANK[String(minSeverity || "low").trim().toLowerCase()] ?? 1;
  return sevRank >= floorRank;
}

export function isStrictlyVerifiedFix(finding: ReviewFinding): boolean {
  return (
    finding.is_fix_valid === true &&
    typeof finding.suggested_fix === "string" &&
    finding.suggested_fix.trim().length > 0 &&
    STRICT_VERIFIED_METHODS.has(String(finding.validation_method || ""))
  );
}

export function buildDiagnosticSpecs(
  findings: ReviewFinding[],
  options: { lineCount: number; minSeverity?: string }
): DiagnosticSpec[] {
  const maxLine = Math.max(1, options.lineCount);
  const floor = options.minSeverity || "low";
  const specs: DiagnosticSpec[] = [];

  for (const f of findings || []) {
    if (!meetsMinSeverity(f.severity, floor)) continue;

    const rawStart =
      typeof f.line_start === "number" && Number.isFinite(f.line_start)
        ? f.line_start
        : typeof f.line_number === "number" && Number.isFinite(f.line_number)
          ? f.line_number
          : 1;
    const startLine = Math.max(0, Math.min(maxLine - 1, Math.floor(rawStart) - 1));
    const rawEnd =
      typeof f.line_end === "number" && Number.isFinite(f.line_end) ? f.line_end : rawStart;
    const endLine = Math.max(startLine, Math.min(maxLine - 1, Math.floor(rawEnd) - 1));

    const label = String(f.severity || "info").toUpperCase();
    const title = String(f.title || "Code Sarathi Finding");
    const desc = String(f.description || "").trim();
    const impact = f.impact ? `\nImpact: ${String(f.impact).trim()}` : "";
    const message = desc ? `[${label}] ${title}: ${desc}${impact}` : `[${label}] ${title}${impact}`;

    let quickFix: QuickFixSpec | null = null;
    if (typeof f.suggested_fix === "string" && f.suggested_fix.trim().length > 0) {
      const verified = isStrictlyVerifiedFix(f);
      quickFix = {
        title: verified
          ? `Code Sarathi: Apply syntax-verified fix (${f.rule_id || "Fix"})`
          : `Code Sarathi: Apply unverified fix — review carefully (${f.rule_id || "Fix"})`,
        replacement: f.suggested_fix,
        startLine,
        endLine,
        isVerified: verified,
      };
    }

    specs.push({
      startLine,
      endLine,
      severity: mapSeverity(f.severity),
      message,
      code: String(f.rule_id || "CODE-SARATHI"),
      source: "Code Sarathi",
      quickFix,
    });
  }

  return specs;
}

export function normalizeLanguageId(vsCodeLangId: string): string {
  const map: Record<string, string> = {
    python: "python",
    javascript: "javascript",
    javascriptreact: "javascript",
    typescript: "typescript",
    typescriptreact: "typescript",
    go: "go",
    java: "java",
    rust: "rust",
    cpp: "cpp",
    c: "c",
    csharp: "csharp",
    ruby: "ruby",
    php: "php",
    sql: "sql",
    html: "html",
    css: "css",
    yaml: "yaml",
    json: "json",
    jsonc: "json",
    toml: "toml",
    dockerfile: "dockerfile",
    shellscript: "bash",
    kotlin: "kotlin",
    swift: "swift",
    markdown: "markdown",
    ini: "ini",
  };
  return map[String(vsCodeLangId || "").toLowerCase()] || "auto";
}
