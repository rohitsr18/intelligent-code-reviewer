"""Repository Architectural Context & Clean Architecture Linter.

Analyzes code and multi-file diffs to enforce enterprise clean architecture:
1. Layer Boundary Enforcement (Hexagonal / Onion / Clean Architecture):
   - Domain/Core layer must NOT import presentation, API controllers, or direct web frameworks (FastAPI/Flask).
   - Domain/Core layer must NOT import outer delivery or storage infrastructure.
   - Services layer must NOT depend on HTTP route controllers.
2. Direct Database & Storage Leaks in Controllers:
   - Route handlers must NOT execute raw database SQL queries directly (bypassing service/repository layers).
3. Circular Dependency & Cyclical Import Detection:
   - Traces import dependency graphs across modified files/modules to catch circular import loops (A -> B -> A).
4. Shared Mutable State & Concurrency Hazards:
   - Module-level unsynchronized mutable objects (lists, dicts, sets) modified within functions.
5. God Object & Bloated Module Anti-Patterns:
   - Classes exceeding cohesion thresholds (oversized methods and responsibility bloating).
"""

import ast
import logging
import re
from collections import deque
from typing import Deque, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding
from app.security.sanitizer import redact_snippet

logger = logging.getLogger(__name__)


class ArchFinding(BaseModel):
    rule_id: str
    severity: FindingSeverity
    title: str
    description: str
    line_number: Optional[int] = None
    file_path: Optional[str] = None
    code_snippet: Optional[str] = None
    suggested_fix: Optional[str] = None


class ArchLintReport(BaseModel):
    overall_arch_score: float = 100.0
    is_compliant: bool = True
    layer_violations_count: int = 0
    circular_deps_count: int = 0
    anti_patterns_count: int = 0
    findings: List[ArchFinding] = Field(default_factory=list)

    def to_review_findings(self) -> List[ReviewFinding]:
        """Convert architectural lint findings into unified ReviewFinding objects."""
        review_findings = []
        for f in self.findings:
            review_findings.append(
                ReviewFinding(
                    category=FindingCategory.ARCHITECTURE,
                    severity=f.severity,
                    title=f"[{f.rule_id}] {f.title}",
                    description=f"{f.description}\n\n**Architectural Guideline**: {f.suggested_fix or 'Enforce clean architecture boundaries'}",
                    line_start=f.line_number,
                    line_end=f.line_number,
                    rule_id=f.rule_id,
                    suggested_fix=f.suggested_fix,
                )
            )
        return review_findings


class RepoArchitecturalLinter:
    """Enterprise Clean Architecture & Layer Boundary Linter."""

    FORBIDDEN_CORE_IMPORTS = {
        "fastapi",
        "flask",
        "django.http",
        "starlette",
        "app.api",
        "app.routers",
        "api",
        "routers",
        "controllers",
        "views",
    }

    FORBIDDEN_SERVICE_IMPORTS = {
        "app.api",
        "app.routers",
        "api",
        "routers",
        "controllers",
        "views",
    }

    def __init__(self) -> None:
        pass

    def lint(
        self,
        code_or_diff: str,
        filename: Optional[str] = None,
        language: str = "auto",
    ) -> ArchLintReport:
        """Lint code or diff for architectural boundary and dependency violations."""
        if not code_or_diff or not code_or_diff.strip():
            return ArchLintReport()

        findings: List[ArchFinding] = []
        is_diff = "diff --git a/" in code_or_diff or "\n+++ " in code_or_diff

        if is_diff:
            file_units = self._extract_diff_files(code_or_diff)
            # Check circular imports across multi-file diff
            findings.extend(self._detect_circular_dependencies(file_units))

            # Check per-file layer boundaries and anti-patterns
            for f_path, content in file_units.items():
                findings.extend(self._lint_single_file(content, filename=f_path))
        else:
            findings.extend(self._lint_single_file(code_or_diff, filename=filename))

        # Deduplicate and redact sensitive snippets
        unique_findings = []
        seen = set()
        for f in findings:
            key = (f.rule_id, f.file_path, f.line_number, f.title)
            if key not in seen:
                seen.add(key)
                if f.code_snippet:
                    f.code_snippet = redact_snippet(f.code_snippet)
                if f.file_path:
                    f.file_path = redact_snippet(f.file_path)
                if f.title:
                    f.title = redact_snippet(f.title) or f.title
                if f.description:
                    f.description = redact_snippet(f.description) or f.description
                if f.suggested_fix:
                    f.suggested_fix = redact_snippet(f.suggested_fix)
                unique_findings.append(f)

        # Metrics
        layer_count = sum(1 for f in unique_findings if f.rule_id.startswith("ARCH-LAYER"))
        circular_count = sum(1 for f in unique_findings if f.rule_id.startswith("ARCH-CIRCULAR"))
        anti_pattern_count = sum(
            1
            for f in unique_findings
            if f.rule_id.startswith("ARCH-ANTI")
            or f.rule_id.startswith("ARCH-SHARED")
            or f.rule_id.startswith("ARCH-LEAKY")
        )

        # Scoring
        penalty = 0.0
        for f in unique_findings:
            if f.severity == FindingSeverity.CRITICAL:
                penalty += 35.0
            elif f.severity == FindingSeverity.HIGH:
                penalty += 20.0
            elif f.severity == FindingSeverity.MEDIUM:
                penalty += 10.0
            else:
                penalty += 5.0

        score = max(0.0, round(100.0 - penalty, 1))

        return ArchLintReport(
            overall_arch_score=score,
            is_compliant=(layer_count == 0 and circular_count == 0 and score >= 85.0),
            layer_violations_count=layer_count,
            circular_deps_count=circular_count,
            anti_patterns_count=anti_pattern_count,
            findings=unique_findings,
        )

    def _extract_diff_files(self, diff_text: str) -> Dict[str, str]:
        """Split a unified diff cleanly using diff_utils (handles quoted paths, metadata headers, deletions)."""
        from app.reviewer.diff_utils import extract_target_lines_with_numbers, split_unified_diff

        files: Dict[str, str] = {}
        for pf in split_unified_diff(diff_text):
            if pf.is_deleted or not pf.display_path:
                continue
            target_lines = [ln for _, ln in extract_target_lines_with_numbers(pf.lines)]
            if target_lines:
                files[pf.display_path] = "\n".join(target_lines)
        return files

    _CORE_INFRA_ALLOWLIST = {
        "config.py",
        "logging.py",
        "rate_limiter.py",
        "settings.py",
        "telemetry.py",
    }

    def _lint_single_file(self, code: str, filename: Optional[str] = None) -> List[ArchFinding]:
        """Lint an individual Python file for boundary violations, leaks, and anti-patterns."""
        findings: List[ArchFinding] = []
        fname = (filename or "").replace("\\", "/").lower()
        basename = fname.rsplit("/", 1)[-1]

        # Skip Python AST/import rules for explicitly non-Python files
        if "." in basename and not basename.endswith(".py"):
            return findings

        parts = [p for p in fname.split("/") if p]
        dir_parts = set(parts[:-1])
        is_test_path = "tests" in dir_parts or "test" in dir_parts
        is_core_layer = (
            not is_test_path
            and bool(dir_parts & {"core", "domain", "entities"})
            and basename not in self._CORE_INFRA_ALLOWLIST
        )
        is_service_layer = not is_test_path and bool(
            dir_parts & {"services", "service", "use_cases"}
        )
        is_controller_layer = not is_test_path and bool(
            dir_parts & {"api", "routers", "controllers", "routes"}
        )

        try:
            tree = ast.parse(code)
            lines = code.splitlines()

            # Inspect AST for imports
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    imported_modules = []
                    if isinstance(node, ast.Import):
                        imported_modules = [a.name for a in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        base = node.module or ""
                        if base:
                            imported_modules.append(base)
                        for a in node.names:
                            if a.name != "*":
                                imported_modules.append(f"{base}.{a.name}" if base else a.name)

                    lineno = getattr(node, "lineno", 1)
                    snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""

                    for mod in imported_modules:
                        mod_lower = mod.lower()

                        # Core Layer Boundary Rule
                        if is_core_layer:
                            if any(
                                mod_lower == f or mod_lower.startswith(f + ".")
                                for f in self.FORBIDDEN_CORE_IMPORTS
                            ):
                                findings.append(
                                    ArchFinding(
                                        rule_id="ARCH-LAYER-CORE-IMPORT-001",
                                        severity=FindingSeverity.HIGH,
                                        title=f"Core Domain Inversion Violation: Importing '{mod}'",
                                        description=f"Core/domain module '{filename or 'core'}' directly imports outer delivery module '{mod}'. Clean architecture requires domain rules to remain pure and framework-agnostic.",
                                        line_number=lineno,
                                        file_path=filename,
                                        code_snippet=snippet,
                                        suggested_fix="Decouple domain logic from outer delivery layers. Inject dependencies via interfaces / abstract base classes.",
                                    )
                                )

                        # Service Layer Boundary Rule
                        elif is_service_layer:
                            if any(
                                mod_lower == f or mod_lower.startswith(f + ".")
                                for f in self.FORBIDDEN_SERVICE_IMPORTS
                            ):
                                findings.append(
                                    ArchFinding(
                                        rule_id="ARCH-LAYER-SERVICE-WEB-IMPORT-001",
                                        severity=FindingSeverity.HIGH,
                                        title=f"Service Layer Upward Coupling: Importing '{mod}'",
                                        description=f"Business service '{filename or 'service'}' imports web/API controller module '{mod}'. Application services must not depend on presentation controllers.",
                                        line_number=lineno,
                                        file_path=filename,
                                        code_snippet=snippet,
                                        suggested_fix="Remove presentation dependency. Controllers should call services, never the reverse.",
                                    )
                                )

            # 2. Check for God Object / Bloated Class Anti-Pattern
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    method_count = sum(
                        1
                        for item in node.body
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                    )
                    if method_count >= 20:
                        findings.append(
                            ArchFinding(
                                rule_id="ARCH-ANTI-GOD-OBJECT-001",
                                severity=FindingSeverity.MEDIUM,
                                title=f"God Object Anti-Pattern in Class '{node.name}'",
                                description=f"Class '{node.name}' defines {method_count} methods, indicating excessive responsibilities and violation of the Single Responsibility Principle.",
                                line_number=node.lineno,
                                file_path=filename,
                                code_snippet=f"class {node.name}:  # {method_count} methods",
                                suggested_fix=f"Refactor '{node.name}' into cohesive, smaller single-purpose classes or delegate responsibilities.",
                            )
                        )

            # 3. Check for Unsynchronized Module-Level Mutable State (Assign AND AnnAssign)
            module_mutables: Set[str] = set()
            for stmt in tree.body:
                if isinstance(stmt, ast.Assign) and isinstance(
                    stmt.value, (ast.Dict, ast.List, ast.Set)
                ):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            module_mutables.add(target.id)
                elif (
                    isinstance(stmt, ast.AnnAssign)
                    and isinstance(stmt.target, ast.Name)
                    and isinstance(stmt.value, (ast.Dict, ast.List, ast.Set))
                ):
                    module_mutables.add(stmt.target.id)

            if module_mutables:
                # Check if any function mutates these globals without a lock
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for inner in ast.walk(node):
                            if isinstance(inner, ast.Call) and isinstance(
                                inner.func, ast.Attribute
                            ):
                                if (
                                    isinstance(inner.func.value, ast.Name)
                                    and inner.func.value.id in module_mutables
                                ):
                                    if inner.func.attr in (
                                        "append",
                                        "extend",
                                        "insert",
                                        "update",
                                        "add",
                                        "pop",
                                        "clear",
                                    ):
                                        var_name = inner.func.value.id
                                        lineno = getattr(inner, "lineno", node.lineno)
                                        snippet = (
                                            lines[lineno - 1].strip()
                                            if 1 <= lineno <= len(lines)
                                            else ""
                                        )
                                        findings.append(
                                            ArchFinding(
                                                rule_id="ARCH-SHARED-MUTABLE-STATE-001",
                                                severity=FindingSeverity.HIGH,
                                                title=f"Unsynchronized Global Mutable State: '{var_name}'",
                                                description=f"Function '{node.name}' mutates module-level collection '{var_name}.{inner.func.attr}()'. In concurrent multi-threaded or async environments, this introduces race conditions.",
                                                line_number=lineno,
                                                file_path=filename,
                                                code_snippet=snippet,
                                                suggested_fix=f"Scope '{var_name}' within an instance, use dependency injection, or guard mutations with an async/thread Lock.",
                                            )
                                        )

        except (SyntaxError, ValueError, RecursionError):
            # Fallback regex for imports if snippet is partial/incomplete
            for lineno, line in enumerate(code.splitlines(), 1):
                m = re.search(r"""(?:from|import)\s+([a-zA-Z0-9_\.]+)""", line)
                if m:
                    mod = m.group(1)
                    mod_lower = mod.lower()
                    if is_core_layer and any(
                        mod_lower == f or mod_lower.startswith(f + ".")
                        for f in self.FORBIDDEN_CORE_IMPORTS
                    ):
                        findings.append(
                            ArchFinding(
                                rule_id="ARCH-LAYER-CORE-IMPORT-001",
                                severity=FindingSeverity.HIGH,
                                title=f"Core Domain Inversion Violation: Importing '{mod}'",
                                description=f"Core/domain module '{filename or 'core'}' directly imports outer delivery module '{mod}'. Clean architecture requires domain rules to remain pure and framework-agnostic.",
                                line_number=lineno,
                                file_path=filename,
                                code_snippet=line.strip(),
                                suggested_fix="Decouple domain logic from outer delivery layers. Inject dependencies via interfaces / abstract base classes.",
                            )
                        )
                    elif is_service_layer and any(
                        mod_lower == f or mod_lower.startswith(f + ".")
                        for f in self.FORBIDDEN_SERVICE_IMPORTS
                    ):
                        findings.append(
                            ArchFinding(
                                rule_id="ARCH-LAYER-SERVICE-WEB-IMPORT-001",
                                severity=FindingSeverity.HIGH,
                                title=f"Service Layer Upward Coupling: Importing '{mod}'",
                                description=f"Business service '{filename or 'service'}' imports web/API controller module '{mod}'. Application services must not depend on presentation controllers.",
                                line_number=lineno,
                                file_path=filename,
                                code_snippet=line.strip(),
                                suggested_fix="Remove presentation dependency. Controllers should call services, never the reverse.",
                            )
                        )

        # 4. Check for Leaky DB Abstraction in API Controllers (Regex)
        if is_controller_layer:
            raw_sql_patterns = re.compile(
                r"""\b(?:cursor\.execute|db\.execute|session\.execute)\s*\(\s*['"]\s*(SELECT|INSERT|UPDATE|DELETE)\b""",
                re.IGNORECASE,
            )
            for lineno, line in enumerate(code.splitlines(), 1):
                if raw_sql_patterns.search(line):
                    findings.append(
                        ArchFinding(
                            rule_id="ARCH-LEAKY-DB-CONTROLLER-001",
                            severity=FindingSeverity.MEDIUM,
                            title="Direct Database SQL Execution in API Controller",
                            description="API controller directly executes raw SQL queries, bypassing repository and domain service abstractions.",
                            line_number=lineno,
                            file_path=filename,
                            code_snippet=line.strip(),
                            suggested_fix="Encapsulate database access within a repository class or data service layer.",
                        )
                    )

        return findings

    def _detect_circular_dependencies(self, file_units: Dict[str, str]) -> List[ArchFinding]:
        """Detect circular import loops between files in multi-file diffs."""
        findings = []
        import_graph: Dict[str, Set[str]] = {}

        for f_path, content in file_units.items():
            f_norm = self._normalize_mod_name(f_path)
            import_graph[f_norm] = set()

            try:
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for name in node.names:
                            import_graph[f_norm].add(self._normalize_mod_name(name.name))
                    elif isinstance(node, ast.ImportFrom):
                        if node.level > 0:
                            pkg_parts = f_norm.split(".")
                            up = max(0, len(pkg_parts) - node.level)
                            base = ".".join(pkg_parts[:up])
                            target_mod = (
                                f"{base}.{node.module}"
                                if (base and node.module)
                                else (node.module or base)
                            )
                            if target_mod:
                                import_graph[f_norm].add(self._normalize_mod_name(target_mod))
                            for alias in node.names:
                                cand = f"{target_mod}.{alias.name}" if target_mod else alias.name
                                import_graph[f_norm].add(self._normalize_mod_name(cand))
                        elif node.module:
                            norm_mod = self._normalize_mod_name(node.module)
                            import_graph[f_norm].add(norm_mod)
                            for alias in node.names:
                                import_graph[f_norm].add(
                                    self._normalize_mod_name(f"{node.module}.{alias.name}")
                                )
            except (SyntaxError, ValueError, RecursionError):
                # Regex fallback for imports
                for m in re.finditer(r"""(?:from|import)\s+([a-zA-Z0-9_\.]+)""", content):
                    import_graph[f_norm].add(self._normalize_mod_name(m.group(1)))

        # Iterative Tarjan's Strongly Connected Components: O(V + E), immune to RecursionError
        index_counter = 0
        indices: Dict[str, int] = {}
        lowlinks: Dict[str, int] = {}
        on_stack: Set[str] = set()
        tarjan_stack: List[str] = []
        sccs: List[List[str]] = []

        for start_mod in sorted(import_graph.keys()):
            if start_mod in indices:
                continue
            call_stack: List[Tuple[str, List[str], int]] = []
            indices[start_mod] = index_counter
            lowlinks[start_mod] = index_counter
            index_counter += 1
            tarjan_stack.append(start_mod)
            on_stack.add(start_mod)
            neighbors = [d for d in sorted(import_graph.get(start_mod, set())) if d in import_graph]
            call_stack.append((start_mod, neighbors, 0))

            while call_stack:
                cur_mod, nbrs, pos = call_stack[-1]
                if pos < len(nbrs):
                    dep = nbrs[pos]
                    call_stack[-1] = (cur_mod, nbrs, pos + 1)
                    if dep not in indices:
                        indices[dep] = index_counter
                        lowlinks[dep] = index_counter
                        index_counter += 1
                        tarjan_stack.append(dep)
                        on_stack.add(dep)
                        dep_nbrs = [
                            d for d in sorted(import_graph.get(dep, set())) if d in import_graph
                        ]
                        call_stack.append((dep, dep_nbrs, 0))
                    elif dep in on_stack:
                        lowlinks[cur_mod] = min(lowlinks[cur_mod], indices[dep])
                else:
                    call_stack.pop()
                    if call_stack:
                        parent = call_stack[-1][0]
                        lowlinks[parent] = min(lowlinks[parent], lowlinks[cur_mod])
                    if lowlinks[cur_mod] == indices[cur_mod]:
                        comp: List[str] = []
                        while True:
                            w = tarjan_stack.pop()
                            on_stack.remove(w)
                            comp.append(w)
                            if w == cur_mod:
                                break
                        if len(comp) >= 2:
                            sccs.append(comp)

        # Extract one deterministic representative cycle per SCC (capped at 20 findings)
        for comp in sccs[:20]:
            comp_set = set(comp)
            start = min(comp)
            visited_local: Set[str] = {start}
            queue: Deque[Tuple[str, List[str]]] = deque([(start, [start])])
            found_cycle: Optional[List[str]] = None
            while queue and found_cycle is None:
                curr, path = queue.popleft()
                for nxt in sorted(import_graph.get(curr, set())):
                    if nxt not in comp_set:
                        continue
                    if nxt == start and len(path) >= 2:
                        found_cycle = path
                        break
                    if nxt not in visited_local:
                        visited_local.add(nxt)
                        queue.append((nxt, path + [nxt]))
            canon = found_cycle or sorted(comp)
            chain = " -> ".join(list(canon) + [canon[0]])
            findings.append(
                ArchFinding(
                    rule_id="ARCH-CIRCULAR-IMPORT-001",
                    severity=FindingSeverity.CRITICAL,
                    title=f"Circular Import Cycle: '{chain}'",
                    description=(
                        f"Detected circular import dependency chain ({chain}). "
                        "This causes runtime ImportError or partial initialization failures."
                    ),
                    line_number=1,
                    file_path=canon[0],
                    code_snippet=chain,
                    suggested_fix="Break the circular dependency by extracting shared models/interfaces into a separate module.",
                )
            )

        return findings

    def _normalize_mod_name(self, path_or_mod: str) -> str:
        """Convert file path or import string to normalized module dot path."""
        p = path_or_mod.replace("\\", "/").strip()
        p = p.removesuffix(".py")
        p = re.sub(r"^app/", "app.", p)
        p = p.replace("/", ".")
        return p
