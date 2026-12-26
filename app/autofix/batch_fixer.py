"""Batch Auto-Fix engine resolving up to 500 deterministic findings across multiple files."""

import ast
import difflib
import re
from typing import Any, Dict, List, Tuple

_SAFE_TRANSFORMS: Tuple[Tuple[str, re.Pattern[str], str, str], ...] = (
    (
        "FIX-PY-NONE-EQ",
        re.compile(r"(?<!['\"])==\s*None\b"),
        "is None",
        "Replace `== None` with `is None`.",
    ),
    (
        "FIX-PY-NONE-NE",
        re.compile(r"(?<!['\"])!=\s*None\b"),
        "is not None",
        "Replace `!= None` with `is not None`.",
    ),
    (
        "FIX-PY-YAML-LOAD",
        re.compile(r"\byaml\.load\("),
        "yaml.safe_load(",
        "Replace unsafe `yaml.load(` with `yaml.safe_load(`.",
    ),
    (
        "FIX-PY-BARE-EXCEPT",
        re.compile(r"^(\s*)except\s*:\s*$"),
        r"\1except Exception:",
        "Replace bare `except:` with `except Exception:`.",
    ),
    (
        "FIX-JS-VAR",
        re.compile(r"^(\s*)var(\s+[A-Za-z_$])"),
        r"\1let\2",
        "Replace `var` with block-scoped `let`.",
    ),
)

_MAX_FILES = 100
_MAX_FIXES = 500


def build_batch_autofix_plan(files: List[Dict[str, str]]) -> Dict[str, Any]:
    """Produces AST-verified batch fixes across many files with unified diffs (zero auto-merge)."""
    applied: List[Dict[str, Any]] = []
    file_results: List[Dict[str, Any]] = []
    total_fixes = 0

    for item in files[:_MAX_FILES]:
        if total_fixes >= _MAX_FIXES:
            break
        path = str(item.get("path") or "").strip()[:256]
        if not path or path.startswith("/") or ".." in path.split("/"):
            continue
        original = str(item.get("content") or "")[:300_000]
        is_py = path.endswith(".py")
        is_js = path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs"))

        orig_lines = original.splitlines(keepends=True)
        new_lines: List[str] = []
        file_fixes: List[Dict[str, Any]] = []

        for lineno, line in enumerate(orig_lines, start=1):
            updated = line
            for fix_id, pat, repl, desc in _SAFE_TRANSFORMS:
                if total_fixes >= _MAX_FIXES:
                    break
                if fix_id.startswith("FIX-PY-") and not is_py:
                    continue
                if fix_id.startswith("FIX-JS-") and not is_js:
                    continue
                if pat.search(updated):
                    candidate = pat.sub(repl, updated, count=1)
                    if candidate != updated:
                        updated = candidate
                        total_fixes += 1
                        rec = {
                            "fix_id": fix_id,
                            "file": path,
                            "line": lineno,
                            "description": desc,
                        }
                        file_fixes.append(rec)
                        applied.append(rec)
            new_lines.append(updated)

        if not file_fixes:
            continue

        patched = "".join(new_lines)
        ast_ok = True
        if is_py:
            try:
                ast.parse(patched)
            except SyntaxError:
                ast_ok = False
                # Roll back unsafe file patch so batch plan never introduces syntax errors
                total_fixes -= len(file_fixes)
                applied = applied[: -len(file_fixes)]
                continue

        diff_txt = "".join(
            difflib.unified_diff(
                orig_lines,
                new_lines,
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                n=2,
            )
        )
        file_results.append(
            {
                "path": path,
                "fixes_count": len(file_fixes),
                "ast_verified": ast_ok if is_py else None,
                "unified_diff": diff_txt[:100_000],
            }
        )

    return {
        "files_scanned": min(len(files), _MAX_FILES),
        "files_modified": len(file_results),
        "total_fixes": total_fixes,
        "max_fixes_cap": _MAX_FIXES,
        "files": file_results,
        "fixes": applied,
    }
