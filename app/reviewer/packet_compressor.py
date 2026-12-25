"""Zero-Cost Tier-1 Deterministic Gate & Token-Compressed Review Packet builder.

Strips boilerplate implementation bodies while preserving AST signatures, docstrings,
imports, decorators, callers, and modified diff hunks so BYOK/free-tier LLM spend stays minimal.
"""

import ast
import re
from typing import List, Optional, Tuple

from pydantic import BaseModel, Field

from app.reviewer.diff_utils import is_unified_diff, split_lines_lf

_SIG_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:def|class|function|func|fn|pub\s+fn|interface|type|struct|enum|impl|import|from|require\(|use\s+|package\s+)"
)
_COMMENT_OR_BLANK_RE = re.compile(r"^\s*(?:#|//|/\*|\*|\*/|$)")
_DOC_EXTS = (".md", ".rst", ".txt", ".license", ".gitignore")


class CompressedPacket(BaseModel):
    original_chars: int
    compressed_chars: int
    reduction_pct: float = Field(ge=0.0, le=100.0)
    estimated_tokens_saved: int = Field(ge=0)
    compressed_packet: str
    preserved_symbols: List[str] = Field(default_factory=list)
    tier1_skipped_llm: bool = False
    skip_reason: Optional[str] = None


class ReviewPacketCompressor:
    """Builds compact, high-signal Review Packets from sanitized source code or unified diffs."""

    def __init__(self, *, max_body_lines: int = 4) -> None:
        self.max_body_lines = max(1, max_body_lines)

    def should_skip_llm_tier1(
        self,
        code: str,
        *,
        filename: Optional[str] = None,
        tier1_only: bool = False,
        has_security_or_high_findings: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        if tier1_only:
            return (
                True,
                "tier1_only mode requested; deterministic engine executed at zero LLM cost.",
            )
        if has_security_or_high_findings:
            return False, None
        lines = split_lines_lf(code or "")
        if not lines:
            return True, "Empty input skipped at Tier-1."
        if is_unified_diff(code):
            changed_lines = [
                ln[1:]
                for ln in lines
                if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))
            ]
            if changed_lines and all(_COMMENT_OR_BLANK_RE.match(ln) for ln in changed_lines):
                return True, "Diff modifies comments/whitespace only; LLM review skipped."
        else:
            if all(_COMMENT_OR_BLANK_RE.match(ln) for ln in lines):
                return True, "Code contains comments/whitespace only; LLM review skipped."
        if filename and filename.lower().endswith(_DOC_EXTS):
            return True, f"Documentation/metadata file ({filename}) handled at Tier-1."
        return False, None

    def compress(
        self,
        sanitized_code: str,
        *,
        language: str = "auto",
        filename: Optional[str] = None,
        tier1_only: bool = False,
        has_security_or_high_findings: bool = False,
    ) -> CompressedPacket:
        raw = sanitized_code or ""
        orig_chars = len(raw)
        skip_llm, skip_reason = self.should_skip_llm_tier1(
            raw,
            filename=filename,
            tier1_only=tier1_only,
            has_security_or_high_findings=has_security_or_high_findings,
        )
        preserved_symbols: List[str] = []

        if is_unified_diff(raw):
            packet = self._compress_diff(raw, preserved_symbols)
        elif (language or "").lower() == "python" or (filename or "").lower().endswith(".py"):
            packet = self._compress_python(raw, preserved_symbols)
        else:
            packet = self._compress_generic(raw, preserved_symbols)

        comp_chars = len(packet)
        if orig_chars == 0 or comp_chars >= orig_chars:
            packet = raw
            comp_chars = orig_chars
        reduction_pct = (
            round(((orig_chars - comp_chars) / orig_chars) * 100.0, 1) if orig_chars else 0.0
        )
        tokens_saved = max(0, (orig_chars - comp_chars) // 4)

        return CompressedPacket(
            original_chars=orig_chars,
            compressed_chars=comp_chars,
            reduction_pct=max(0.0, min(100.0, reduction_pct)),
            estimated_tokens_saved=tokens_saved,
            compressed_packet=packet,
            preserved_symbols=preserved_symbols[:50],
            tier1_skipped_llm=skip_llm,
            skip_reason=skip_reason,
        )

    def _compress_python(self, code: str, symbols: List[str]) -> str:
        lines = split_lines_lf(code)
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return self._compress_generic(code, symbols)

        keep_lines: set = set()
        omitted_ranges: List[Tuple[int, int, str]] = []

        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)):
                end = getattr(node, "end_lineno", node.lineno) or node.lineno
                keep_lines.update(range(node.lineno, end + 1))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                symbols.append(node.name)
                for dec in node.decorator_list:
                    keep_lines.update(
                        range(
                            dec.lineno, (getattr(dec, "end_lineno", dec.lineno) or dec.lineno) + 1
                        )
                    )
                if isinstance(node, ast.ClassDef):
                    keep_lines.add(node.lineno)
                    if (
                        node.body
                        and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and isinstance(node.body[0].value.value, str)
                    ):
                        ds = node.body[0]
                        keep_lines.update(
                            range(
                                ds.lineno, (getattr(ds, "end_lineno", ds.lineno) or ds.lineno) + 1
                            )
                        )
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            symbols.append(f"{node.name}.{item.name}")
                            self._collect_func_packet(item, keep_lines, omitted_ranges)
                        elif isinstance(item, (ast.Assign, ast.AnnAssign)):
                            keep_lines.update(
                                range(
                                    item.lineno,
                                    (getattr(item, "end_lineno", item.lineno) or item.lineno) + 1,
                                )
                            )
                else:
                    self._collect_func_packet(node, keep_lines, omitted_ranges)

        out: List[str] = []
        omitted_starts = {start: (end, indent) for start, end, indent in omitted_ranges}
        idx = 1
        while idx <= len(lines):
            if idx in omitted_starts:
                end_ln, indent = omitted_starts[idx]
                count = end_ln - idx + 1
                out.append(f"{indent}# ... [{count} boilerplate lines compressed] ...")
                idx = end_ln + 1
                continue
            if idx in keep_lines:
                out.append(lines[idx - 1])
            idx += 1
        return "\n".join(out)

    def _collect_func_packet(
        self,
        func: ast.AST,
        keep_lines: set,
        omitted_ranges: List[Tuple[int, int, str]],
    ) -> None:
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        body = func.body
        if not body:
            keep_lines.add(func.lineno)
            return
        first_body = body[0]
        # Keep signature lines up to start of body
        keep_lines.update(range(func.lineno, first_body.lineno))
        start_idx = 0
        if (
            isinstance(first_body, ast.Expr)
            and isinstance(first_body.value, ast.Constant)
            and isinstance(first_body.value.value, str)
        ):
            ds_end = getattr(first_body, "end_lineno", first_body.lineno) or first_body.lineno
            keep_lines.update(range(first_body.lineno, ds_end + 1))
            start_idx = 1

        remaining = body[start_idx:]
        if not remaining:
            return
        rem_start = remaining[0].lineno
        rem_end = getattr(remaining[-1], "end_lineno", remaining[-1].lineno) or remaining[-1].lineno
        if (rem_end - rem_start + 1) <= self.max_body_lines:
            keep_lines.update(range(rem_start, rem_end + 1))
        else:
            # Keep first line + last return/raise statement, compress interior boilerplate
            keep_lines.add(rem_start)
            last_stmt = remaining[-1]
            last_end = getattr(last_stmt, "end_lineno", last_stmt.lineno) or last_stmt.lineno
            if last_stmt.lineno > rem_start + 1:
                indent = " " * (getattr(first_body, "col_offset", 4) or 4)
                omitted_ranges.append((rem_start + 1, last_stmt.lineno - 1, indent))
                keep_lines.update(range(last_stmt.lineno, last_end + 1))
            else:
                keep_lines.update(range(rem_start, last_end + 1))

    def _compress_diff(self, diff_text: str, symbols: List[str]) -> str:
        lines = split_lines_lf(diff_text)
        out: List[str] = []
        ctx_run = 0
        for ln in lines:
            if ln.startswith(
                ("diff --git ", "--- ", "+++ ", "@@ ", "index ", "new file ", "deleted file ")
            ):
                if ctx_run > 2:
                    out.append(f" ... [{ctx_run - 2} unchanged context lines compressed] ...")
                ctx_run = 0
                out.append(ln)
            elif ln.startswith(("+", "-")):
                if ctx_run > 2:
                    out.append(f" ... [{ctx_run - 2} unchanged context lines compressed] ...")
                ctx_run = 0
                out.append(ln)
                if _SIG_LINE_RE.match(ln[1:]):
                    symbols.append(ln[1:].strip()[:80])
            else:
                ctx_run += 1
                if ctx_run <= 2:
                    out.append(ln)
        if ctx_run > 2:
            out.append(f" ... [{ctx_run - 2} unchanged context lines compressed] ...")
        return "\n".join(out)

    def _compress_generic(self, code: str, symbols: List[str]) -> str:
        lines = split_lines_lf(code)
        out: List[str] = []
        omitted = 0
        for ln in lines:
            if _SIG_LINE_RE.match(ln):
                if omitted:
                    out.append(f"// ... [{omitted} lines compressed] ...")
                    omitted = 0
                out.append(ln)
                symbols.append(ln.strip()[:80])
            elif len(out) < 3 or _COMMENT_OR_BLANK_RE.match(ln) and omitted == 0:
                out.append(ln)
            else:
                omitted += 1
        if omitted:
            out.append(f"// ... [{omitted} lines compressed] ...")
        return "\n".join(out)
