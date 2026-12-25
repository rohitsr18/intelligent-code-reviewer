"""AST Compilation and Syntax Dry-Run Fix Validator.

Performs deterministic AST parsing (Python), strict JSON validation (rejecting
NaN/Infinity), real unified-diff validation, and language-aware delimiter
balancing on suggested code fixes. Non-Python/non-JSON languages are honestly
labeled as heuristic-checked rather than compiler-validated.
"""

import ast
import json
import re
import textwrap
from typing import List, Optional, Tuple

from pydantic import BaseModel

from app.reviewer.diff_utils import is_unified_diff
from app.reviewer.models import ReviewFinding

_PY_BLOCK_HEADER_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|class|if|elif|else|for|while|try|except|finally|with|match|case)\b.*:\s*$"
)
_SLASH_COMMENT_LANGS = {
    "javascript",
    "js",
    "mjs",
    "cjs",
    "jsx",
    "typescript",
    "ts",
    "mts",
    "cts",
    "tsx",
    "go",
    "golang",
    "rust",
    "rs",
    "java",
    "c",
    "cpp",
    "c++",
    "csharp",
    "cs",
    "kotlin",
    "kt",
    "swift",
    "php",
    "css",
    "scss",
}
_HASH_COMMENT_LANGS = {
    "python",
    "python3",
    "py",
    "py3",
    "bash",
    "sh",
    "shell",
    "zsh",
    "yaml",
    "yml",
    "ruby",
    "rb",
    "dockerfile",
    "toml",
    "ini",
}


def _reject_json_constants(val: str) -> None:
    raise ValueError(f"Non-standard JSON constant: {val}")


class FixValidationResult(BaseModel):
    is_valid: bool
    cleaned_fix: Optional[str] = None
    error_message: Optional[str] = None
    syntax_confidence: float = 1.0
    validation_method: str = "ast"


class FixValidator:
    """Automated syntax validator for suggested code fixes."""

    def _norm_lang(self, language: str) -> str:
        lang = (language or "python").lower().strip()
        if lang in ("py", "py3", "python3"):
            return "python"
        if lang in ("js", "mjs", "cjs", "jsx"):
            return "javascript"
        if lang in ("ts", "mts", "cts", "tsx"):
            return "typescript"
        if lang in ("c++",):
            return "cpp"
        return lang

    def validate_fix(self, fix_snippet: str, language: str = "python") -> FixValidationResult:
        if not fix_snippet or not fix_snippet.strip():
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=None,
                error_message="Empty suggested fix",
                syntax_confidence=0.0,
                validation_method="none",
            )

        raw_lang = (language or "python").lower().strip()
        lang = self._norm_lang(raw_lang)
        cleaned = fix_snippet.strip()

        # Strip markdown fences if wrapped in ```
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()

        # Re-check emptiness AFTER fence stripping (fixes ```python\n``` bypass)
        if not cleaned:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=None,
                error_message="Empty suggested fix after stripping code fence",
                syntax_confidence=0.0,
                validation_method="none",
            )

        # Require genuine unified diff structure (not any lone '--- ' line!)
        if is_unified_diff(cleaned) and ("@@ -" in cleaned or cleaned.startswith("diff --git ")):
            return FixValidationResult(
                is_valid=True,
                cleaned_fix=cleaned,
                error_message=None,
                syntax_confidence=0.85,
                validation_method="unified_diff",
            )

        is_balanced, balance_err = self._check_delimiter_balance(cleaned, language=raw_lang)
        if not is_balanced:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=cleaned,
                error_message=f"Syntax Error: Unbalanced delimiters ({balance_err})",
                syntax_confidence=0.2,
                validation_method="heuristic_delimiters",
            )

        if lang == "python":
            return self._validate_python_syntax(cleaned)
        if lang == "json":
            return self._validate_json_syntax(cleaned)

        return FixValidationResult(
            is_valid=True,
            cleaned_fix=cleaned,
            error_message=None,
            syntax_confidence=0.5,
            validation_method="heuristic_delimiters",
        )

    def _validate_python_syntax(self, code: str) -> FixValidationResult:
        if "\x00" in code:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=code,
                error_message="Python Syntax Compilation Error: source contains null byte",
                syntax_confidence=0.0,
                validation_method="ast",
            )

        code_to_parse = code
        non_empty = [
            ln for ln in code.splitlines() if ln.strip() and not ln.strip().startswith("#")
        ]
        if non_empty and _PY_BLOCK_HEADER_RE.match(non_empty[-1]):
            last_indent = len(non_empty[-1]) - len(non_empty[-1].lstrip(" \t"))
            code_to_parse = code + "\n" + (" " * (last_indent + 4)) + "pass"

        try:
            ast.parse(code_to_parse)
            return FixValidationResult(
                is_valid=True, cleaned_fix=code, syntax_confidence=1.0, validation_method="ast"
            )
        except (SyntaxError, ValueError, RecursionError):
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
        except (SyntaxError, ValueError, RecursionError):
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
        except (ValueError, RecursionError) as e:
            return FixValidationResult(
                is_valid=False,
                cleaned_fix=code,
                error_message=f"Python Syntax Compilation Error: {e}",
                syntax_confidence=0.0,
                validation_method="ast",
            )

    def _validate_json_syntax(self, code: str) -> FixValidationResult:
        try:
            json.loads(code, parse_constant=_reject_json_constants)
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
        """Checks delimiter balance with language-aware comments, raw strings, lifetimes, and case syntax."""
        stack: List[str] = []
        matching = {")": "(", "]": "[", "}": "{"}
        lang = language.lower().strip()
        uses_slash_comments = lang in _SLASH_COMMENT_LANGS
        uses_hash_comments = lang in _HASH_COMMENT_LANGS
        uses_sql_comments = lang == "sql"
        uses_go_raw_backtick = lang in ("go", "golang")
        is_rust = lang in ("rust", "rs")
        is_bash = lang in ("bash", "sh", "shell", "zsh")

        i = 0
        n = len(code)
        quote: Optional[str] = None

        while i < n:
            ch = code[i]
            nxt = code[i : i + 2]

            if quote is not None:
                # Go backtick raw strings do NOT treat backslash as an escape character
                if ch == "\\" and not (uses_go_raw_backtick and quote == "`"):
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
                # Avoid treating Bash `${#arr[@]}` as a comment!
                if is_bash and i > 0 and code[i - 1] == "{":
                    i += 1
                    continue
                nl = code.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if uses_sql_comments and nxt == "--":
                nl = code.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if uses_slash_comments and nxt == "//":
                nl = code.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if (uses_slash_comments or uses_sql_comments) and nxt == "/*":
                end_c = code.find("*/", i + 2)
                if end_c == -1:
                    return False, "Unterminated block comment"
                i = end_c + 2
                continue

            # Rust lifetimes (e.g. 'a, 'static) are NOT char literals
            if (
                is_rust
                and ch == "'"
                and i + 1 < n
                and (code[i + 1].isalpha() or code[i + 1] == "_")
            ):
                j = i + 1
                while j < n and (code[j].isalnum() or code[j] == "_"):
                    j += 1
                if j >= n or code[j] != "'":
                    i = j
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
                # Bash `case $x in a) echo hi;; esac` uses unmatched ')' as pattern terminator
                if is_bash and ch == ")" and not stack:
                    i += 1
                    continue
                if not stack or stack[-1] != matching[ch]:
                    return False, f"Unexpected closing '{ch}' at position {i}"
                stack.pop()
            i += 1

        if quote is not None:
            return False, "Unterminated string literal"
        if stack:
            return False, f"Unclosed delimiter '{stack[-1]}'"
        return True, None

    def _warning_comment(self, language: str, lines: List[str]) -> str:
        lang = language.lower().strip()
        if lang in ("css", "scss"):
            return "\n".join(f"/* {ln} */" for ln in lines)
        if lang in ("html", "htm", "xml", "svg"):
            return "\n".join(f"<!-- {ln} -->" for ln in lines)
        if lang == "sql":
            return "\n".join(f"-- {ln}" for ln in lines)
        prefix = "//" if lang in _SLASH_COMMENT_LANGS else "#"
        return "\n".join(f"{prefix} {ln}" for ln in lines)

    def validate_and_sanitize_findings(
        self, findings: List[ReviewFinding], language: str = "python"
    ) -> List[ReviewFinding]:
        for finding in findings:
            if not finding.suggested_fix:
                continue

            val_res = self.validate_fix(finding.suggested_fix, language=language)
            finding.is_fix_valid = val_res.is_valid
            finding.validation_method = val_res.validation_method
            finding.syntax_confidence = val_res.syntax_confidence
            if val_res.is_valid:
                finding.suggested_fix = val_res.cleaned_fix
                if val_res.validation_method == "heuristic_delimiters":
                    finding.fix_validation_note = (
                        f"Delimiter-checked only (no bundled compiler for {language})."
                    )
            else:
                finding.fix_validation_note = val_res.error_message
                if language.lower().strip() == "json":
                    continue
                warning_block = self._warning_comment(
                    language,
                    [
                        "[Dry-Run Warning: Code suggestion failed syntax check]",
                        f"Error: {val_res.error_message}",
                    ],
                )
                finding.suggested_fix = f"{warning_block}\n{finding.suggested_fix}"
        return findings
