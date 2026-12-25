"""AST Compilation and Syntax Dry-Run Fix Validator.

Performs deterministic AST parsing (Python), JSON validation, unified-diff detection,
and comment/triple-quote-aware delimiter balancing on suggested code fixes.
Non-Python/non-JSON languages are honestly labeled as heuristic-checked rather than
compiler-validated.
"""

import ast
import json
import re
import textwrap
from typing import List, Optional, Tuple
from pydantic import BaseModel

from app.reviewer.models import ReviewFinding

_PY_BLOCK_HEADER_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|class|if|elif|else|for|while|try|except|finally|with|match|case)\b.*:\s*$"
)
_SLASH_COMMENT_LANGS = {
    "javascript", "js", "typescript", "ts", "go", "golang", "rust", "rs",
    "java", "c", "cpp", "csharp", "cs", "kotlin", "swift", "php", "css",
}


class FixValidationResult(BaseModel):
    is_valid: bool
    cleaned_fix: Optional[str] = None
    error_message: Optional[str] = None
    syntax_confidence: float = 1.0
    validation_method: str = "ast"


class FixValidator:
    """Automated syntax validator for suggested code fixes."""

    def validate_fix(self, fix_snippet: str, language: str = "python") -> FixValidationResult:
        if not fix_snippet or not fix_snippet.strip():
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=None,
                error_message="Empty suggested fix",
                syntax_confidence=0.0,
                validation_method="none",
            )

        lang = language.lower().strip()
        cleaned = fix_snippet.strip()

        # Strip markdown fences if wrapped in ```
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()

        # Recognize unified diff patches (do not pass patch headers to ast.parse)
        if self._looks_like_unified_diff(cleaned):
            return FixValidationResult(
                is_valid=True,
                cleaned_fix=cleaned,
                error_message=None,
                syntax_confidence=0.85,
                validation_method="unified_diff",
            )

        # Comment- and triple-quote-aware delimiter check
        is_balanced, balance_err = self._check_delimiter_balance(cleaned, language=lang)
        if not is_balanced:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=cleaned,
                error_message=f"Syntax Error: Unbalanced delimiters ({balance_err})",
                syntax_confidence=0.2,
                validation_method="heuristic_delimiters",
            )

        if lang in ("python", "py"):
            return self._validate_python_syntax(cleaned)
        if lang == "json":
            return self._validate_json_syntax(cleaned)

        # Honest confidence for languages without a bundled local compiler
        return FixValidationResult(
            is_valid=True,
            cleaned_fix=cleaned,
            error_message=None,
            syntax_confidence=0.5,
            validation_method="heuristic_delimiters",
        )

    def _looks_like_unified_diff(self, text: str) -> bool:
        lines = text.splitlines()
        has_hunk = any(ln.startswith("@@ ") for ln in lines)
        has_hdr = any(ln.startswith(("--- ", "+++ ", "diff --git ")) for ln in lines)
        return has_hunk or has_hdr

    def _validate_python_syntax(self, code: str) -> FixValidationResult:
        code_to_parse = code
        non_empty = [l for l in code.splitlines() if l.strip() and not l.strip().startswith("#")]
        if non_empty and _PY_BLOCK_HEADER_RE.match(non_empty[-1]):
            code_to_parse = code + "\n    pass"

        try:
            ast.parse(code_to_parse)
            return FixValidationResult(
                is_valid=True, cleaned_fix=code, syntax_confidence=1.0, validation_method="ast"
            )
        except SyntaxError:
            pass

        dedented = textwrap.dedent(code_to_parse)
        try:
            ast.parse(dedented)
            return FixValidationResult(
                is_valid=True,
                cleaned_fix=textwrap.dedent(code),
                syntax_confidence=0.95,
                validation_method="ast",
            )
        except SyntaxError:
            pass

        try:
            ast.parse(f"dummy_assignment = (\n{dedented}\n)")
            return FixValidationResult(
                is_valid=True,
                cleaned_fix=textwrap.dedent(code),
                syntax_confidence=0.9,
                validation_method="ast",
            )
        except SyntaxError as e:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=code,
                error_message=f"Python Syntax Compilation Error: {e.msg} at line {e.lineno}",
                syntax_confidence=0.0,
                validation_method="ast",
            )

    def _validate_json_syntax(self, code: str) -> FixValidationResult:
        try:
            json.loads(code)
            return FixValidationResult(
                is_valid=True, cleaned_fix=code, syntax_confidence=1.0, validation_method="json"
            )
        except Exception as e:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=code,
                error_message=f"Invalid JSON: {e}",
                syntax_confidence=0.0,
                validation_method="json",
            )

    def _check_delimiter_balance(
        self, code: str, language: str = "python"
    ) -> Tuple[bool, Optional[str]]:
        """Checks delimiter balance while properly skipping comments and triple-quoted strings."""
        stack: List[str] = []
        matching = {")": "(", "]": "[", "}": "{"}
        uses_slash_comments = language in _SLASH_COMMENT_LANGS
        uses_hash_comments = language in ("python", "py", "bash", "sh", "shell", "yaml", "yml", "ruby", "rb", "dockerfile")

        i = 0
        n = len(code)
        quote: Optional[str] = None

        while i < n:
            ch = code[i]
            nxt = code[i : i + 2]

            if quote is not None:
                if ch == "\\":
                    i += 2
                    continue
                if code.startswith(quote, i):
                    i += len(quote)
                    quote = None
                    continue
                i += 1
                continue

            # Comments
            if uses_hash_comments and ch == "#":
                nl = code.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if uses_slash_comments and nxt == "//":
                nl = code.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if uses_slash_comments and nxt == "/*":
                end_c = code.find("*/", i + 2)
                if end_c == -1:
                    return False, "Unterminated block comment"
                i = end_c + 2
                continue

            # Triple-quoted strings
            if code[i : i + 3] in ('"""', "'''"):
                quote = code[i : i + 3]
                i += 3
                continue
            if ch in ("'", '"', "`"):
                quote = ch
                i += 1
                continue

            if ch in matching.values():
                stack.append(ch)
            elif ch in matching:
                if not stack or stack[-1] != matching[ch]:
                    return False, f"Unexpected closing '{char_repr(ch)}' at position {i}"
                stack.pop()
            i += 1

        if quote is not None:
            return False, "Unterminated string literal"
        if stack:
            return False, f"Unclosed delimiter '{stack[-1]}'"
        return True, None

    def _warning_prefix(self, language: str) -> str:
        lang = language.lower().strip()
        if lang in _SLASH_COMMENT_LANGS:
            return "//"
        return "#"

    def validate_and_sanitize_findings(
        self, findings: List[ReviewFinding], language: str = "python"
    ) -> List[ReviewFinding]:
        prefix = self._warning_prefix(language)
        for finding in findings:
            if not finding.suggested_fix:
                continue

            val_res = self.validate_fix(finding.suggested_fix, language=language)
            finding.is_fix_valid = val_res.is_valid
            if val_res.is_valid:
                finding.suggested_fix = val_res.cleaned_fix
                if val_res.validation_method == "heuristic_delimiters":
                    finding.fix_validation_note = (
                        f"Delimiter-checked only (no bundled compiler for {language})."
                    )
            else:
                finding.fix_validation_note = val_res.error_message
                if language.lower().strip() == "json":
                    # Do not corrupt JSON snippets with comments
                    continue
                finding.suggested_fix = (
                    f"{prefix} [Dry-Run Warning: Code suggestion failed syntax check]\n"
                    f"{prefix} Error: {val_res.error_message}\n"
                    f"{finding.suggested_fix}"
                )
        return findings


def char_repr(ch: str) -> str:
    return ch
