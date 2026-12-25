import * as vscode from "vscode";
import type { QuickFixSpec } from "./diagnostics.ts";

export class CodeSarathiActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  private readonly fixesByDoc = new Map<string, QuickFixSpec[]>();

  public setFixes(documentUri: string, fixes: QuickFixSpec[]): void {
    this.fixesByDoc.set(documentUri, fixes);
  }

  public clearFixes(documentUri: string): void {
    this.fixesByDoc.delete(documentUri);
  }

  public provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range | vscode.Selection
  ): vscode.CodeAction[] {
    const fixes = this.fixesByDoc.get(document.uri.toString()) || [];
    const actions: vscode.CodeAction[] = [];

    for (const fix of fixes) {
      const fixRange = document.validateRange(
        new vscode.Range(
          fix.startLine,
          0,
          fix.endLine,
          document.lineAt(Math.min(fix.endLine, Math.max(0, document.lineCount - 1))).text.length
        )
      );
      if (!fixRange.intersection(range)) continue;

      const action = new vscode.CodeAction(fix.title, vscode.CodeActionKind.QuickFix);
      action.isPreferred = fix.isVerified;
      const edit = new vscode.WorkspaceEdit();
      const origLine = document.lineAt(Math.min(fix.startLine, document.lineCount - 1)).text;
      const indent = origLine.slice(0, origLine.length - origLine.trimStart().length);
      const indented = fix.replacement
        .split(/\r?\n/)
        .map((ln) => (ln.trim() && !/^[ \t]/.test(ln) ? `${indent}${ln}` : ln))
        .join("\n");
      edit.replace(document.uri, fixRange, indented);
      action.edit = edit;
      actions.push(action);
    }

    if (actions.length > 0) {
      const autoPrAction = new vscode.CodeAction(
        "Code Sarathi: Plan Verified Auto-PR Fixes",
        vscode.CodeActionKind.QuickFix
      );
      autoPrAction.command = {
        command: "codeSarathi.planAutoFix",
        title: "Plan Verified Auto-PR Fixes",
      };
      actions.push(autoPrAction);
    }

    return actions;
  }
}
