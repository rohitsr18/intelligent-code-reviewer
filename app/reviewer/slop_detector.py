"""AI Slop & Hallucination Detector — zero-LLM-cost AST and heuristic analyzer.

Detects dead code, unnecessary abstractions, duplicated logic, hallucinated/deprecated
library APIs, and newly introduced branches lacking edge-case tests. All emitted snippets
are strictly passed through redact_snippet().
"""

import ast
import hashlib
import re
from typing import Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from app.reviewer.diff_utils import is_unified_diff, split_lines_lf
from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding
from app.security.sanitizer import redact_snippet

_HALLUCINATED_OR_DEPRECATED_APIS: Tuple[Tuple[re.Pattern, str, str, str], ...] = (
    (
        re.compile(r"\brequests\.get_json\s*\("),
        "SLOP-API-001",
        "Hallucinated API: requests.get_json()",
        "Use `resp = requests.get(url, timeout=10); data = resp.json()`.",
    ),
    (
        re.compile(r"\bnp\.(?:float|int|bool|object|str)\b(?!\d|_)"),
        "SLOP-API-002",
        "Removed NumPy Alias (np.float / np.int / np.bool)",
        "Use built-in Python types (`float`, `int`, `bool`) or sized types (`np.float64`).",
    ),
    (
        re.compile(r"\.append\s*\([^)]*ignore_index\s*="),
        "SLOP-API-003",
        "Removed pandas DataFrame.append() API",
        "Use `pd.concat([df, other], ignore_index=True)`.",
    ),
    (
        re.compile(r"\bcollections\.(?:MutableMapping|Mapping|Iterable|Sequence|Callable)\b"),
        "SLOP-API-004",
        "Removed collections ABC Import Path",
        "Import abstract base classes from `collections.abc` (Python 3.10+).",
    ),
    (
        re.compile(r"\.assertEquals\s*\("),
        "SLOP-API-005",
        "Removed unittest.assertEquals()",
        "Replace with `self.assertEqual(a, b)`.",
    ),
    (
        re.compile(r"@asyncio\.coroutine\b"),
        "SLOP-API-006",
        "Removed @asyncio.coroutine Decorator",
        "Use native `async def` / `await` syntax.",
    ),
    (
        re.compile(r"\bnew\s+Buffer\s*\("),
        "SLOP-API-007",
        "Deprecated/Unsafe Node.js new Buffer()",
        "Use `Buffer.from(...)` or `Buffer.alloc(...)`.",
    ),
    (
        re.compile(r"\bcrypto\.createCipher\s*\("),
        "SLOP-API-008",
        "Deprecated Node.js crypto.createCipher()",
        "Use `crypto.createCipheriv('aes-256-gcm', key, iv)`.",
    ),
    (
        re.compile(r"\bfs\.exists\s*\("),
        "SLOP-API-009",
        "Deprecated Node.js fs.exists() API",
        "Use `fs.promises.access()` or `fs.existsSync()`.",
    ),
)


class SlopFinding(BaseModel):
    rule_id: str
    kind: str  # dead_code | abstraction | duplication | hallucination | missing_branch_tests
    severity: FindingSeverity
    title: str
    description: str
    line_start: Optional[int] = None
    suggested_fix: Optional[str] = None


class SlopReport(BaseModel):
    slop_score: int = Field(ge=0, le=100)
    total_findings: int = 0
    dead_code_count: int = 0
    abstraction_count: int = 0
    duplication_count: int = 0
    hallucination_count: int = 0
    missing_branch_tests_count: int = 0
    findings: List[SlopFinding] = Field(default_factory=list)

    def to_review_findings(self) -> List[ReviewFinding]:
        return [
            ReviewFinding(
                category=FindingCategory.MAINTAINABILITY,
                severity=f.severity,
                title=f.title,
                description=f.description,
                line_start=f.line_start,
                suggested_fix=f.suggested_fix,
                rule_id=f.rule_id,
            )
            for f in self.findings
        ]


def _extract_added_code(code_or_diff: str) -> str:
    if not is_unified_diff(code_or_diff):
        return code_or_diff
    lines = split_lines_lf(code_or_diff)
    return "\n".join(ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++"))


class AISlopDetector:
    """Flags AI-generated bloat, dead code, hallucinations, duplication, and untested branches."""

    def detect(
        self,
        code_or_diff: str,
        *,
        filename: Optional[str] = None,
        language: str = "auto",
    ) -> SlopReport:
        raw = _extract_added_code(code_or_diff or "")
        lines = split_lines_lf(raw)
        findings: List[SlopFinding] = []

        # 1. Hallucinated / deprecated API scan (cross-language)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "//", "/*", "*")):
                continue
            for pat, rule_id, title, fix in _HALLUCINATED_OR_DEPRECATED_APIS:
                if pat.search(stripped):
                    safe_snip = redact_snippet(stripped[:120]) or stripped[:120]
                    findings.append(
                        SlopFinding(
                            rule_id=rule_id,
                            kind="hallucination",
                            severity=FindingSeverity.HIGH,
                            title=title,
                            description=f"Detected deprecated/hallucinated API usage: `{safe_snip}`.",
                            line_start=idx,
                            suggested_fix=fix,
                        )
                    )

        is_py = (language or "").lower() == "python" or (filename or "").lower().endswith(".py")
        if is_py or ("def " in raw and "import " in raw):
            findings.extend(self._analyze_python_ast(raw, filename=filename))

        # 2. Duplicated non-trivial block scan (sliding 5-line window)
        findings.extend(self._detect_duplicated_blocks(lines))

        # Redact every emitted field defensively
        for f in findings:
            f.title = redact_snippet(f.title) or f.title
            f.description = redact_snippet(f.description) or f.description

        dead_c = sum(1 for f in findings if f.kind == "dead_code")
        abs_c = sum(1 for f in findings if f.kind == "abstraction")
        dup_c = sum(1 for f in findings if f.kind == "duplication")
        hal_c = sum(1 for f in findings if f.kind == "hallucination")
        tst_c = sum(1 for f in findings if f.kind == "missing_branch_tests")
        penalty = dead_c * 8 + abs_c * 6 + dup_c * 10 + hal_c * 18 + tst_c * 6
        return SlopReport(
            slop_score=max(0, 100 - penalty),
            total_findings=len(findings),
            dead_code_count=dead_c,
            abstraction_count=abs_c,
            duplication_count=dup_c,
            hallucination_count=hal_c,
            missing_branch_tests_count=tst_c,
            findings=findings[:40],
        )

    def _analyze_python_ast(
        self, code: str, *, filename: Optional[str] = None
    ) -> List[SlopFinding]:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []

        out: List[SlopFinding] = []
        used_names: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used_names.add(node.id)
            elif isinstance(node, ast.Attribute):
                used_names.add(node.attr)

        is_test_file = bool(
            filename and ("test_" in filename.lower() or "/tests/" in filename.lower())
        )

        for node in ast.walk(tree):
            # Unreachable statements after return/raise/break/continue
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.If, ast.For, ast.While)
            ):
                body = getattr(node, "body", [])
                for i, stmt in enumerate(body[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                        nxt = body[i + 1]
                        out.append(
                            SlopFinding(
                                rule_id="SLOP-DEAD-001",
                                kind="dead_code",
                                severity=FindingSeverity.MEDIUM,
                                title="Unreachable Dead Code",
                                description=f"Statement on line {nxt.lineno} is unreachable after `{type(stmt).__name__.lower()}`.",
                                line_start=nxt.lineno,
                                suggested_fix="Remove unreachable code after control-flow exit.",
                            )
                        )
                        break

        # Top-level checks: unused private helpers, pass-through wrappers, untested branchy functions
        test_bodies_text = " ".join(
            ast.unparse(n) if hasattr(ast, "unparse") else ""
            for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
        )
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    node.name.startswith("_")
                    and not node.name.startswith("__")
                    and node.name not in used_names
                ):
                    out.append(
                        SlopFinding(
                            rule_id="SLOP-DEAD-002",
                            kind="dead_code",
                            severity=FindingSeverity.LOW,
                            title=f"Unused Private Helper: {node.name}",
                            description=f"Private function `{node.name}` is defined but never called in this module.",
                            line_start=node.lineno,
                            suggested_fix="Remove unused helper or wire it into the caller path.",
                        )
                    )
                # Pass-through wrapper function (single `return other_fn(*args, **kwargs)` or same args)
                if (
                    len(node.body) == 1
                    and isinstance(node.body[0], ast.Return)
                    and isinstance(node.body[0].value, ast.Call)
                    and not node.decorator_list
                ):
                    call_node = node.body[0].value
                    arg_names = [a.arg for a in node.args.args]
                    passed = [a.id for a in call_node.args if isinstance(a, ast.Name)]
                    if arg_names and passed == arg_names and not call_node.keywords:
                        out.append(
                            SlopFinding(
                                rule_id="SLOP-ABS-001",
                                kind="abstraction",
                                severity=FindingSeverity.LOW,
                                title=f"Unnecessary Pass-Through Wrapper: {node.name}",
                                description=f"Function `{node.name}` forwards its arguments unchanged to another call.",
                                line_start=node.lineno,
                                suggested_fix="Inline the wrapped call directly unless preserving a public contract.",
                            )
                        )
                # Missing edge-case tests on branchy non-test functions
                if (
                    not is_test_file
                    and not node.name.startswith("test_")
                    and not node.name.startswith("_")
                    and test_bodies_text
                ):
                    has_branches = any(
                        isinstance(child, (ast.If, ast.Try, ast.Raise)) for child in ast.walk(node)
                    )
                    if has_branches and node.name not in test_bodies_text:
                        out.append(
                            SlopFinding(
                                rule_id="SLOP-TEST-001",
                                kind="missing_branch_tests",
                                severity=FindingSeverity.MEDIUM,
                                title=f"Untested Branch Logic in {node.name}()",
                                description=f"Function `{node.name}` introduces conditional/error branches without matching test coverage in the submitted file.",
                                line_start=node.lineno,
                                suggested_fix=f"Add edge-case unit tests covering branches in `{node.name}()`.",
                            )
                        )
            elif isinstance(node, ast.ClassDef):
                methods = [
                    m for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
                non_init = [m for m in methods if m.name != "__init__"]
                if len(non_init) == 1 and not node.bases and not node.decorator_list:
                    out.append(
                        SlopFinding(
                            rule_id="SLOP-ABS-002",
                            kind="abstraction",
                            severity=FindingSeverity.LOW,
                            title=f"Single-Method Wrapper Class: {node.name}",
                            description=f"Class `{node.name}` wraps a single method without inheritance; a plain function may be simpler.",
                            line_start=node.lineno,
                            suggested_fix="Replace single-method wrapper class with a module-level function if no state is needed.",
                        )
                    )
        return out

    def _detect_duplicated_blocks(self, lines: List[str], window: int = 5) -> List[SlopFinding]:
        norm_lines: List[Tuple[int, str]] = []
        for idx, raw in enumerate(lines, start=1):
            stripped = re.sub(r"\s+", " ", raw.strip())
            if len(stripped) < 12 or stripped.startswith(
                ("#", "//", "/*", "*", "import ", "from ")
            ):
                continue
            norm_lines.append((idx, stripped))

        seen: Dict[str, int] = {}
        reported_lines: Set[int] = set()
        out: List[SlopFinding] = []
        for i in range(0, max(0, len(norm_lines) - window + 1)):
            chunk = "\n".join(text for _, text in norm_lines[i : i + window])
            digest = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16]
            first_line = norm_lines[i][0]
            if digest in seen:
                orig_line = seen[digest]
                if first_line - orig_line >= window and first_line not in reported_lines:
                    reported_lines.add(first_line)
                    out.append(
                        SlopFinding(
                            rule_id="SLOP-DUP-001",
                            kind="duplication",
                            severity=FindingSeverity.MEDIUM,
                            title=f"Duplicated Logic Block (lines {orig_line} & {first_line})",
                            description=f"A {window}+ line block starting at line {first_line} duplicates logic from line {orig_line}.",
                            line_start=first_line,
                            suggested_fix="Extract the repeated logic into a shared helper function.",
                        )
                    )
            else:
                seen[digest] = first_line
        return out
