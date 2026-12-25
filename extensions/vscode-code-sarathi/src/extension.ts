import * as path from "path";
import * as vscode from "vscode";
import { planAutoFix, runFastSastScan, submitFullReview } from "./apiClient.ts";
import { CodeSarathiActionProvider } from "./codeActions.ts";
import {
  buildDiagnosticSpecs,
  normalizeLanguageId,
  type DiagnosticSpec,
  type QuickFixSpec,
} from "./diagnostics.ts";

const SECRET_TOKEN_KEY = "codeSarathi.bearerToken";

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("code-sarathi");
  const actionProvider = new CodeSarathiActionProvider();
  const outputChannel = vscode.window.createOutputChannel("Code Sarathi");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.text = "$(shield) Code Sarathi: Ready";
  statusBar.tooltip =
    "Code Sarathi sends code over HTTPS to your configured server for server-side DLP redaction and review.";
  statusBar.command = "codeSarathi.reviewFile";
  statusBar.show();

  const debounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const activeControllers = new Map<string, AbortController>();
  const lastReviewIds = new Map<string, string>();

  function getConfig() {
    const cfg = vscode.workspace.getConfiguration("codeSarathi");
    return {
      serverUrl: cfg.get<string>("serverUrl", "http://127.0.0.1:8080"),
      enableRealTime: cfg.get<boolean>("enableRealTime", true),
      reviewOnSave: cfg.get<boolean>("reviewOnSave", true),
      debounceMs: cfg.get<number>("debounceMs", 800),
      minSeverity: cfg.get<string>("minSeverity", "low"),
      maxFileSizeBytes: cfg.get<number>("maxFileSizeBytes", 500000),
      requestTimeoutMs: cfg.get<number>("requestTimeoutMs", 30000),
    };
  }

  function abortExisting(docKey: string): AbortController {
    const prev = activeControllers.get(docKey);
    if (prev) prev.abort();
    const controller = new AbortController();
    activeControllers.set(docKey, controller);
    return controller;
  }

  function applySpecs(doc: vscode.TextDocument, specs: DiagnosticSpec[]): void {
    const vsDiags: vscode.Diagnostic[] = [];
    const fixes: QuickFixSpec[] = [];

    for (const s of specs) {
      const endChar = doc.lineAt(Math.min(s.endLine, Math.max(0, doc.lineCount - 1))).text.length;
      const range = new vscode.Range(s.startLine, 0, s.endLine, Math.max(1, endChar));
      const sev =
        s.severity === "error"
          ? vscode.DiagnosticSeverity.Error
          : s.severity === "warning"
            ? vscode.DiagnosticSeverity.Warning
            : s.severity === "information"
              ? vscode.DiagnosticSeverity.Information
              : vscode.DiagnosticSeverity.Hint;
      const diag = new vscode.Diagnostic(range, s.message, sev);
      diag.code = s.code;
      diag.source = s.source;
      vsDiags.push(diag);
      if (s.quickFix) fixes.push(s.quickFix);
    }

    diagnostics.set(doc.uri, vsDiags);
    actionProvider.setFixes(doc.uri.toString(), fixes);
  }

  async function scanDocument(
    doc: vscode.TextDocument,
    mode: "fast" | "full",
    selectionText?: string
  ): Promise<void> {
    if (doc.uri.scheme !== "file" && doc.uri.scheme !== "untitled") return;
    const cfg = getConfig();
    const text = selectionText ?? doc.getText();
    if (!text.trim()) {
      diagnostics.delete(doc.uri);
      actionProvider.clearFixes(doc.uri.toString());
      return;
    }
    const byteSize = Buffer.byteLength(text, "utf8");
    if (byteSize > cfg.maxFileSizeBytes) {
      outputChannel.appendLine(
        `Skipped ${doc.fileName}: ${byteSize} bytes exceeds maxFileSizeBytes (${cfg.maxFileSizeBytes}).`
      );
      return;
    }

    const docKey = doc.uri.toString();
    const controller = abortExisting(docKey);
    const token = await context.secrets.get(SECRET_TOKEN_KEY);
    const language = normalizeLanguageId(doc.languageId);
    const filename = path.basename(doc.fileName || "untitled");

    statusBar.text = mode === "full" ? "$(sync~spin) Code Sarathi: Reviewing..." : "$(sync~spin) Code Sarathi: Scanning...";
    try {
      if (mode === "fast") {
        const res = await runFastSastScan(
          { code: text, language, filename },
          { serverUrl: cfg.serverUrl, token, timeoutMs: cfg.requestTimeoutMs, signal: controller.signal }
        );
        if (controller.signal.aborted) return;
        const specs = buildDiagnosticSpecs(res.findings || [], {
          lineCount: doc.lineCount,
          minSeverity: cfg.minSeverity,
        });
        applySpecs(doc, specs);
        statusBar.text = specs.length > 0 ? `$(warning) Code Sarathi: ${specs.length}` : "$(pass) Code Sarathi: Clean";
      } else {
        const res = await submitFullReview(
          {
            code: text,
            language,
            filename,
            min_severity: cfg.minSeverity,
            repo_name: vscode.workspace.name || "vscode",
          },
          { serverUrl: cfg.serverUrl, token, timeoutMs: cfg.requestTimeoutMs, signal: controller.signal }
        );
        if (controller.signal.aborted) return;
        if (res.review_id) lastReviewIds.set(docKey, res.review_id);
        const findings = res.analysis?.findings || [];
        const specs = buildDiagnosticSpecs(findings, {
          lineCount: doc.lineCount,
          minSeverity: cfg.minSeverity,
        });
        applySpecs(doc, specs);
        const score = res.analysis?.overall_score ?? 0;
        statusBar.text = `$(shield) Code Sarathi: ${score}/100`;
        if ((res.redactions_count || 0) > 0) {
          vscode.window.showWarningMessage(
            `Code Sarathi masked ${res.redactions_count} secret/PII match(es) server-side before AI review. Rotate exposed credentials.`
          );
        }
        if (res.is_safe_prompt === false) {
          vscode.window.showWarningMessage(
            `Code Sarathi PromptGuard flagged suspicious content (${(res.flags || []).join(", ")}).`
          );
        }
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      statusBar.text = "$(error) Code Sarathi: Offline";
      outputChannel.appendLine(`Error (${mode}): ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (activeControllers.get(docKey) === controller) {
        activeControllers.delete(docKey);
      }
    }
  }

  context.subscriptions.push(
    diagnostics,
    outputChannel,
    statusBar,
    vscode.languages.registerCodeActionsProvider({ pattern: "**/*" }, actionProvider, {
      providedCodeActionKinds: CodeSarathiActionProvider.providedCodeActionKinds,
    }),
    vscode.workspace.onDidChangeTextDocument((e) => {
      const cfg = getConfig();
      if (!cfg.enableRealTime) return;
      const key = e.document.uri.toString();
      const prev = debounceTimers.get(key);
      if (prev) clearTimeout(prev);
      debounceTimers.set(
        key,
        setTimeout(() => {
          debounceTimers.delete(key);
          void scanDocument(e.document, "fast");
        }, cfg.debounceMs)
      );
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (getConfig().reviewOnSave) void scanDocument(doc, "full");
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = doc.uri.toString();
      const prev = debounceTimers.get(key);
      if (prev) clearTimeout(prev);
      debounceTimers.delete(key);
      const ctrl = activeControllers.get(key);
      if (ctrl) ctrl.abort();
      activeControllers.delete(key);
      diagnostics.delete(doc.uri);
      actionProvider.clearFixes(key);
    }),
    vscode.commands.registerCommand("codeSarathi.reviewFile", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) void scanDocument(editor.document, "full");
    }),
    vscode.commands.registerCommand("codeSarathi.reviewSelection", () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.selection.isEmpty) return;
      void scanDocument(editor.document, "full", editor.document.getText(editor.selection));
    }),
    vscode.commands.registerCommand("codeSarathi.planAutoFix", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      const reviewId = lastReviewIds.get(editor.document.uri.toString());
      if (!reviewId) {
        vscode.window.showInformationMessage("Run 'Code Sarathi: Review Active File' first to generate an Auto-PR plan.");
        return;
      }
      const cfg = getConfig();
      const token = await context.secrets.get(SECRET_TOKEN_KEY);
      const filename = path.basename(editor.document.fileName || "file.py");
      try {
        const plan = await planAutoFix(
          { review_id: reviewId, file_contents: { [filename]: editor.document.getText() } },
          { serverUrl: cfg.serverUrl, token, timeoutMs: cfg.requestTimeoutMs }
        );
        outputChannel.clear();
        outputChannel.appendLine(`Auto-PR Plan Status: ${plan.status}`);
        outputChannel.appendLine(`Proposed Branch: ${plan.branch_name}`);
        for (const p of plan.patches || []) {
          outputChannel.appendLine(`\n--- Patch: ${p.file_path} ---\n${p.unified_diff}`);
        }
        for (const s of plan.skipped_findings || []) {
          outputChannel.appendLine(`Skipped: ${s.title} (${s.reason})`);
        }
        outputChannel.show(true);
      } catch (err) {
        vscode.window.showErrorMessage(`Auto-PR plan failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }),
    vscode.commands.registerCommand("codeSarathi.configureAuth", async () => {
      const token = await vscode.window.showInputBox({
        prompt: "Enter your Code Sarathi API or Google Cloud IAP Bearer Token (stored securely in VS Code SecretStorage)",
        password: true,
        ignoreFocusOut: true,
      });
      if (token && token.trim()) {
        await context.secrets.store(SECRET_TOKEN_KEY, token.trim());
        vscode.window.showInformationMessage("Code Sarathi token saved to SecretStorage.");
      }
    }),
    vscode.commands.registerCommand("codeSarathi.clearAuth", async () => {
      await context.secrets.delete(SECRET_TOKEN_KEY);
      vscode.window.showInformationMessage("Code Sarathi token removed from SecretStorage.");
    })
  );
}

export function deactivate(): void {
  // Subscriptions are disposed automatically by VS Code
}
