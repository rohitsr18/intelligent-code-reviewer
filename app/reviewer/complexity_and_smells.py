"""Complex function analysis, extensible code smell rule packs, and AST-verified bulk docstrings.

Honesty note: reports the exact number of active rules loaded in the registry rather than
inflated marketing counts. Supports custom JSON declarative rule packs so teams can extend rules.
"""

import ast
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Pattern, Tuple

_MAX_CODE_BYTES = 500_000


@dataclass(frozen=True)
class SmellRule:
    rule_id: str
    language: str  # python | js | generic
    severity: str
    category: str
    message: str
    pattern: Pattern[str]


_BUILTIN_SMELL_RULES: Tuple[SmellRule, ...] = (
    SmellRule(
        "SMELL-PY-001",
        "python",
        "medium",
        "error-handling",
        "Bare `except:` swallows KeyboardInterrupt/SystemExit; catch specific exceptions.",
        re.compile(r"^\s*except\s*:\s*(?:#.*)?$"),
    ),
    SmellRule(
        "SMELL-PY-002",
        "python",
        "low",
        "style",
        "Use `is None` / `is not None` instead of equality comparison with `None`.",
        re.compile(r"\b[!=]=\s*None\b"),
    ),
    SmellRule(
        "SMELL-PY-003",
        "python",
        "low",
        "debug-artifact",
        "Debug `print()` or `breakpoint()` left in production code.",
        re.compile(r"^\s*(?:breakpoint\(\)|pdb\.set_trace\(\))"),
    ),
    SmellRule(
        "SMELL-PY-004",
        "python",
        "medium",
        "reliability",
        "Use `logging` instead of `except Exception: pass` silent swallowing.",
        re.compile(r"^\s*pass\s*(?:#.*)?$"),
    ),
    SmellRule(
        "SMELL-JS-001",
        "js",
        "medium",
        "maintainability",
        "Avoid `var`; prefer `const` or `let` for block scoping.",
        re.compile(r"^\s*var\s+[A-Za-z_$]"),
    ),
    SmellRule(
        "SMELL-JS-002",
        "js",
        "low",
        "correctness",
        "Prefer strict equality `===` / `!==` over loose `==` / `!=`.",
        re.compile(r"[^=!]==[^=]|!=[^=]"),
    ),
    SmellRule(
        "SMELL-JS-003",
        "js",
        "low",
        "debug-artifact",
        "Remove `console.log` / `debugger` statement before merging.",
        re.compile(r"\b(?:console\.log\(|debugger\s*;)"),
    ),
    SmellRule(
        "SMELL-GEN-001",
        "generic",
        "low",
        "tech-debt",
        "Unresolved TODO/FIXME/HACK marker — track with an issue ticket.",
        re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b"),
    ),
    SmellRule(
        "SMELL-GEN-002",
        "generic",
        "medium",
        "maintainability",
        "Line exceeds 140 characters; consider splitting for readability.",
        re.compile(r"^.{141,}$"),
    ),
)


def _cyclomatic_complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.ExceptHandler,
                ast.With,
                ast.AsyncWith,
                ast.IfExp,
            ),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(0, len(child.values) - 1)
    return score


def _max_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    branch_types = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)
    best = depth
    for child in ast.iter_child_nodes(node):
        next_d = depth + 1 if isinstance(child, branch_types) else depth
        best = max(best, _max_nesting_depth(child, next_d))
    return best


def analyze_complexity_and_smells(
    code: str,
    *,
    language: str = "python",
    max_cyclomatic: int = 10,
    max_nesting: int = 4,
    max_params: int = 6,
    max_function_lines: int = 60,
    custom_rules: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Computes function complexity metrics and runs builtin + custom smell rule packs."""
    bounded = (code or "")[:_MAX_CODE_BYTES]
    lang = (language or "python").strip().lower()
    is_py = lang == "python"
    is_js = lang in ("javascript", "typescript", "js", "ts", "jsx", "tsx")

    functions: List[Dict[str, Any]] = []
    complex_functions: List[Dict[str, Any]] = []

    if is_py:
        try:
            tree = ast.parse(bounded)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cyc = _cyclomatic_complexity(node)
                    nest = _max_nesting_depth(node)
                    end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                    length = max(1, end_ln - node.lineno + 1)
                    params = len(node.args.args) + len(node.args.kwonlyargs)
                    issues: List[str] = []
                    if cyc > max_cyclomatic:
                        issues.append(f"cyclomatic={cyc}>{max_cyclomatic}")
                    if nest > max_nesting:
                        issues.append(f"nesting={nest}>{max_nesting}")
                    if params > max_params:
                        issues.append(f"params={params}>{max_params}")
                    if length > max_function_lines:
                        issues.append(f"lines={length}>{max_function_lines}")
                    rec = {
                        "name": node.name,
                        "line": node.lineno,
                        "lines": length,
                        "cyclomatic_complexity": cyc,
                        "max_nesting": nest,
                        "param_count": params,
                        "is_complex": bool(issues),
                        "reasons": issues,
                    }
                    functions.append(rec)
                    if issues:
                        complex_functions.append(rec)
        except SyntaxError:
            pass
    else:
        # Lightweight branch heuristic for brace-based languages
        fn_re = re.compile(r"(?:function\s+(\w+)|func\s+(\w+)|(\w+)\s*\([^)]*\)\s*\{)")
        for lineno, line in enumerate(bounded.splitlines(), start=1):
            m = fn_re.search(line)
            if m:
                name = next((g for g in m.groups() if g), f"fn_{lineno}")
                window = "\n".join(bounded.splitlines()[lineno - 1 : lineno + 60])
                cyc = 1 + len(
                    re.findall(r"(?:\b(?:if|else\s+if|for|while|case|catch)\b|&&|\|\|)", window)
                )
                rec = {
                    "name": name,
                    "line": lineno,
                    "lines": min(60, len(window.splitlines())),
                    "cyclomatic_complexity": cyc,
                    "max_nesting": 0,
                    "param_count": 0,
                    "is_complex": cyc > max_cyclomatic,
                    "reasons": (
                        [f"cyclomatic={cyc}>{max_cyclomatic}"] if cyc > max_cyclomatic else []
                    ),
                }
                functions.append(rec)
                if rec["is_complex"]:
                    complex_functions.append(rec)

    active_rules: List[SmellRule] = [
        r
        for r in _BUILTIN_SMELL_RULES
        if r.language == "generic"
        or (is_py and r.language == "python")
        or (is_js and r.language == "js")
    ]
    rejected_custom = 0
    for idx, cr in enumerate((custom_rules or [])[:100]):
        pat_raw = str(cr.get("pattern") or "")
        if not pat_raw or len(pat_raw) > 200:
            rejected_custom += 1
            continue
        try:
            compiled = re.compile(pat_raw)
        except re.error:
            rejected_custom += 1
            continue
        active_rules.append(
            SmellRule(
                rule_id=str(cr.get("rule_id") or f"CUSTOM-{idx + 1:03d}")[:32],
                language=str(cr.get("language") or "generic")[:16],
                severity=str(cr.get("severity") or "low")[:16],
                category=str(cr.get("category") or "custom")[:32],
                message=str(cr.get("message") or "Custom rule match.")[:240],
                pattern=compiled,
            )
        )

    smells: List[Dict[str, Any]] = []
    lines = bounded.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for rule in active_rules:
            if rule.pattern.search(line):
                smells.append(
                    {
                        "rule_id": rule.rule_id,
                        "severity": rule.severity,
                        "category": rule.category,
                        "line": lineno,
                        "message": rule.message,
                    }
                )
        if len(smells) >= 300:
            break

    return {
        "language": lang,
        "rules_loaded": len(active_rules),
        "custom_rules_rejected": rejected_custom,
        "functions_analyzed": len(functions),
        "complex_functions_count": len(complex_functions),
        "complex_functions": complex_functions[:100],
        "smells_count": len(smells),
        "smells": smells[:300],
    }


def _humanize_name(name: str) -> str:
    return re.sub(r"[_\-]+", " ", name).strip().capitalize() or "Operation"


def _build_py_docstring(node: ast.AST, indent: str) -> List[str]:
    if isinstance(node, ast.ClassDef):
        return [f'{indent}"""{_humanize_name(node.name)}."""']
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    args = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]
    args.extend(a.arg for a in node.args.kwonlyargs)
    if not args:
        return [f'{indent}"""{_humanize_name(node.name)}."""']
    lines = [f'{indent}"""{_humanize_name(node.name)}.', "", f"{indent}Args:"]
    for arg in args:
        lines.append(f"{indent}    {arg}: Input parameter.")
    lines.append(f'{indent}"""')
    return lines


def generate_bulk_docstrings(
    code: str, *, language: str = "python", include_private: bool = False
) -> Dict[str, Any]:
    """Synthesizes AST-verified Google-style docstrings for undocumented Python symbols."""
    bounded = (code or "")[:_MAX_CODE_BYTES]
    lang = (language or "python").strip().lower()
    if lang != "python":
        # Generate JSDoc suggestions for exported JS/TS functions without mutating logic
        suggestions: List[Dict[str, Any]] = []
        for lineno, line in enumerate(bounded.splitlines(), start=1):
            m = re.match(r"^(\s*)(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)", line)
            if m:
                indent, name, params_raw = m.groups()
                params = [
                    p.strip().split(":")[0].split("=")[0].strip()
                    for p in params_raw.split(",")
                    if p.strip()
                ]
                doc_lines = [f"{indent}/**", f"{indent} * {_humanize_name(name)}."]
                for p in params:
                    doc_lines.append(f"{indent} * @param {p} Input value.")
                doc_lines.append(f"{indent} */")
                suggestions.append(
                    {"symbol": name, "line": lineno, "docstring": "\n".join(doc_lines)}
                )
        return {
            "language": lang,
            "generated_count": len(suggestions),
            "ast_verified": False,
            "suggestions": suggestions[:200],
            "updated_code": bounded,
        }

    tree = ast.parse(bounded)
    lines = bounded.splitlines()
    inserts: List[Tuple[int, List[str], str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not include_private and node.name.startswith("_") and not node.name.startswith("__"):
                continue
            if ast.get_docstring(node) is not None or not node.body:
                continue
            first_stmt = node.body[0]
            insert_idx = first_stmt.lineno - 1
            raw_first = lines[insert_idx] if insert_idx < len(lines) else ""
            indent = " " * (len(raw_first) - len(raw_first.lstrip(" ")))
            if not indent:
                indent = " " * (node.col_offset + 4)
            doc_lines = _build_py_docstring(node, indent)
            inserts.append((insert_idx, doc_lines, node.name, node.lineno))

    # Apply bottom-up so earlier line indices remain valid
    inserts.sort(key=lambda item: item[0], reverse=True)
    updated_lines = list(lines)
    generated: List[Dict[str, Any]] = []
    for idx, doc_lines, name, lineno in inserts:
        updated_lines[idx:idx] = doc_lines
        generated.append({"symbol": name, "line": lineno, "docstring": "\n".join(doc_lines)})

    updated_code = "\n".join(updated_lines) + ("\n" if bounded.endswith("\n") else "")
    ast.parse(updated_code)
    generated.reverse()
    return {
        "language": "python",
        "generated_count": len(generated),
        "ast_verified": True,
        "suggestions": generated[:200],
        "updated_code": updated_code,
    }
