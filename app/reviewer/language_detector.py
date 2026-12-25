"""Automatic Programming Language Detector.

Uses file extensions, verified diff headers, strict line-1 shebangs, strict JSON
validation, and capped non-ReDoS syntax heuristics.
"""

import json
import os
import re
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from app.reviewer.diff_utils import is_unified_diff, split_unified_diff

_MAX_HEURISTIC_SCAN_BYTES = 32_768


def _reject_json_constants(val: str) -> None:
    raise ValueError(f"Non-standard JSON constant: {val}")


class LanguageDetectionResult(BaseModel):
    detected_language: str
    confidence: float = Field(ge=0.0, le=1.0)
    detected_by: str  # "extension", "shebang", "syntax_heuristic", "diff_header", "fallback"
    is_ambiguous: bool = False
    candidate_scores: Dict[str, int] = Field(default_factory=dict)


class LanguageDetector:
    """Robust multi-signal, ReDoS-safe programming language classifier."""

    EXTENSION_MAP = {
        ".py": "python",
        ".pyi": "python",
        ".pyw": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".mts": "typescript",
        ".cts": "typescript",
        ".go": "go",
        ".java": "java",
        ".rs": "rust",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".cxx": "cpp",
        ".hpp": "cpp",
        ".h": "cpp",
        ".c": "c",
        ".cs": "csharp",
        ".rb": "ruby",
        ".php": "php",
        ".sql": "sql",
        ".html": "html",
        ".htm": "html",
        ".xml": "xml",
        ".css": "css",
        ".scss": "css",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".toml": "toml",
        ".ini": "ini",
        ".json": "json",
        ".sh": "bash",
        ".bash": "bash",
        ".zsh": "bash",
        ".ps1": "powershell",
        ".kt": "kotlin",
        ".kts": "kotlin",
        ".swift": "swift",
        ".dart": "dart",
        ".scala": "scala",
        ".lua": "lua",
        ".vue": "vue",
        ".svelte": "svelte",
        ".tf": "hcl",
        ".tfvars": "hcl",
        ".hcl": "hcl",
        ".md": "markdown",
        ".markdown": "markdown",
        ".rst": "text",
        ".txt": "text",
        "dockerfile": "dockerfile",
        "makefile": "makefile",
        "jenkinsfile": "groovy",
    }

    # All patterns are bounded / single-line to avoid O(N^2) backtracking
    PATTERNS: Dict[str, List[Tuple[str, int]]] = {
        "python": [
            (r"\bdef\s+[a-zA-Z_]\w*\s*\([^)\n]{0,200}\)(?:\s*->\s*[^:\n]{1,120})?\s*:", 4),
            (r"\b(?:import\s+[a-zA-Z_]|from\s+[a-zA-Z_]\w*\s+import\b)", 3),
            (r"\bclass\s+[a-zA-Z_]\w*(?:\([^)\n]{0,120}\))?\s*:", 3),
            (r"\belif\b", 3),
            (r"__name__\s*==\s*['\"]__main__['\"]", 4),
            (r"\bprint\s*\(", 1),
            (r"\bNone\b|\bTrue\b|\bFalse\b", 2),
        ],
        "typescript": [
            (r":\s*(?:string|number|boolean|any|void|unknown|never)\b", 4),
            (r"\binterface\s+[A-Z]\w*\s*\{", 4),
            (r"\btype\s+[A-Z]\w*\s*=", 4),
            (r"\bas\s+[A-Z]\w*\b", 2),
            (r"\bexport\s+(?:interface|type|class|const)\b", 3),
        ],
        "javascript": [
            (r"\bconsole\.(?:log|error|warn|debug)\s*\(", 4),
            (r"\b(?:const|let|var)\s+[a-zA-Z_$]", 2),
            (r"\bfunction\s+[a-zA-Z_]\w*\s*\([^)\n]{0,200}\)\s*\{", 3),
            (r"=>\s*\{", 2),
            (r"\bimport\s+[^\n;]{1,120}\s+from\s+['\"][^'\n\"]{1,120}['\"]", 3),
            (r"\brequire\s*\(['\"][^'\n\"]{1,120}['\"]\)", 3),
            (r"\bdocument\.(?:getElementById|querySelector)\b", 4),
        ],
        "go": [
            (r"\bpackage\s+[a-zA-Z_]\w*", 5),
            (r"\bfunc\s+(?:\([^)\n]{1,60}\)\s+)?[a-zA-Z_]\w*\s*\([^)\n]{0,200}\)", 4),
            (r"\bfmt\.(?:Println|Printf|Sprintf)\b", 4),
            (r":=\s*", 3),
            (r"\bimport\s*\(\s*\"[a-zA-Z0-9_./]+\"", 4),
        ],
        "java": [
            (r"\bpublic\s+class\s+[a-zA-Z_]\w*", 5),
            (r"\bSystem\.out\.(?:println|print)\s*\(", 5),
            (r"\bpublic\s+static\s+void\s+main\s*\(", 5),
            (r"\bpackage\s+[a-zA-Z_][\w.]*;", 3),
            (r"\b@Override\b", 3),
        ],
        "rust": [
            (r"\bfn\s+[a-zA-Z_]\w*\s*\([^)\n]{0,200}\)\s*(?:->\s*[^{\n]{1,80})?\s*\{", 5),
            (r"\blet\s+mut\b", 4),
            (r"\bprintln!\s*\(", 4),
            (r"\bimpl(?:\s+<[^>\n]{1,60}>)?\s+[A-Z]", 4),
            (r"\bpub(?:\(crate\))?\s+(?:fn|struct|enum)\b", 4),
        ],
        "cpp": [
            (r"#include\s*<[a-zA-Z0-9_./]+>", 4),
            (r"\bstd::(?:cout|cin|string|vector|map|unique_ptr)\b", 5),
            (r"\bcout\s*<<", 4),
            (r"\bcin\s*>>", 4),
            (r"\bnamespace\s+[a-zA-Z_]\w*\s*\{", 3),
        ],
        "c": [
            (r"#include\s*<(?:stdio|stdlib)\.h>", 5),
            (r"\b(?:printf|scanf)\s*\(", 4),
            (r"\bint\s+main\s*\(\s*(?:void|int\s+argc)?", 3),
        ],
        "csharp": [
            (r"\busing\s+System(?:\.[a-zA-Z0-9_]+)*;", 5),
            (r"\bConsole\.WriteLine\s*\(", 5),
            (r"\bpublic\s+class\s+[a-zA-Z_]\w*\s*:\s*[A-Z]", 3),
            (r"\bnamespace\s+[a-zA-Z0-9_.]+\b", 3),
        ],
        "ruby": [
            (r"\bdef\s+[a-zA-Z_]\w*[^\n]{0,120}\n(?:[^\n]*\n){0,40}\s*end\b", 4),
            (r"\b(?:attr_accessor|attr_reader)\b", 4),
            (r"\bputs\s+['\"][^'\n\"]{0,120}['\"]", 3),
            (r"\brequire_relative\b", 3),
        ],
        "php": [
            (r"<\?php\b", 8),
            (r"\$[a-zA-Z_]\w*\s*=", 1),
            (r"\becho\s+['\"][^'\n\"]{0,120}['\"];", 3),
            (r"->\w+\s*\(", 2),
        ],
        "sql": [
            (
                r"(?i)\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|ALTER\s+TABLE)\b",
                5,
            ),
            (r"(?i)\bFROM\s+[a-zA-Z_][\w.]*[^\n;]{0,200}\bWHERE\b", 4),
            (r"(?i)\b(?:GROUP\s+BY|ORDER\s+BY)\b", 3),
            (r"(?i)\bJOIN\s+[a-zA-Z_][\w.]*\s+ON\b", 3),
        ],
        "html": [
            (r"(?i)<!DOCTYPE\s+html>", 6),
            (r"(?i)<\s*(?:html|head|body|div|span|script|p|table)(?:\s[^>\n]{0,200})?>", 4),
            (r"(?i)</\s*(?:html|body|div|p|script)\s*>", 4),
        ],
        "dockerfile": [
            (r"(?i)^(?:FROM|RUN|COPY|ADD|ENTRYPOINT|CMD|ENV|EXPOSE)\s+\S", 5),
        ],
        "yaml": [
            (r"^[a-z][a-z0-9_-]*:\s*(?:\S.*)?$", 2),
            (r"^\s+-\s+\S+", 2),
            (r"^---\s*$", 4),
        ],
        "css": [
            (
                r"(?:^|\n)[ \t]*(?:[.#][a-zA-Z_-][\w-]*|body|html|div|span|h[1-6]|p|a|main|header|footer|button)[ \t]*\{[ \t\r\n]*[a-z-]+:[ \t]*[^;\n]+;",
                5,
            ),
            (r"@(?:media|keyframes|import|layer)\b", 4),
        ],
        "bash": [
            (r"^#!\s*/(?:usr/)?bin/(?:env\s+)?(?:bash|sh|zsh)\b", 6),
            (r"\bif\s+\[\[?[^\]\n]{1,120}\]?\]?;\s*then\b", 4),
            (r"\becho\s+['\"][^'\n\"]{0,120}['\"]", 2),
            (r"\$\([a-zA-Z_][^)\n]{0,120}\)", 2),
            (r"\$(?:HOME|PATH|USER|PWD|SHELL|EDITOR)\b", 3),
        ],
        "kotlin": [
            (r"\bfun\s+[a-zA-Z_]\w*\s*\([^)\n]{0,200}\)", 5),
            (r"\b(?:val|var)\s+[a-zA-Z_]\w*", 3),
            (r"\bprintln\s*\(", 3),
        ],
        "swift": [
            (r"\bimport\s+(?:Foundation|UIKit|SwiftUI)\b", 5),
            (r"\bfunc\s+[a-zA-Z_]\w*\s*\([^)\n]{0,200}\)\s*(?:->\s*[^{\n]{1,80})?\s*\{", 4),
            (r"\blet\s+[a-zA-Z_]\w*:\s*[A-Z]", 3),
        ],
    }

    def detect_from_filename(self, filename: str) -> Optional[str]:
        """Extracts language from filename or path extension (strips quotes)."""
        clean = filename.strip().strip('"').strip("'").replace("\\", "/").lower()
        base = os.path.basename(clean)

        if base in self.EXTENSION_MAP:
            return self.EXTENSION_MAP[base]
        if base.startswith("dockerfile.") or base.endswith(".dockerfile"):
            return "dockerfile"

        _, ext = os.path.splitext(base)
        if ext in self.EXTENSION_MAP:
            return self.EXTENSION_MAP[ext]

        return None

    def detect_from_diff_header(self, code: str) -> Optional[str]:
        """Only extracts extension from genuine unified diff structure."""
        if not is_unified_diff(code):
            return None
        files = split_unified_diff(code)
        for pf in files:
            lang = self.detect_from_filename(pf.display_path)
            if lang:
                return lang
        return None

    def detect_from_shebang(self, code: str) -> Optional[str]:
        """Extracts language strictly from line 1 shebang binary basename."""
        if not code:
            return None
        first_line = code.split("\n", 1)[0].rstrip("\r")
        if not first_line.startswith("#!"):
            return None
        tokens = first_line[2:].strip().split()
        if not tokens:
            return None
        exe = os.path.basename(tokens[0]).lower()
        if exe == "env" and len(tokens) > 1:
            exe = os.path.basename(tokens[1]).lower()
        if exe.startswith("python"):
            return "python"
        if exe in ("node", "nodejs"):
            return "javascript"
        if exe in ("bash", "sh", "zsh", "dash", "ksh"):
            return "bash"
        if exe == "ruby":
            return "ruby"
        if exe == "php":
            return "php"
        return None

    def detect(self, code: str, filename: Optional[str] = None) -> LanguageDetectionResult:
        """Determines programming language using multi-layer bounded signal analysis."""
        if not code or not code.strip():
            return LanguageDetectionResult(
                detected_language="text",
                confidence=0.5,
                detected_by="fallback",
                is_ambiguous=True,
            )

        # 1. Explicit filename extension
        if filename:
            ext_lang = self.detect_from_filename(filename)
            if ext_lang:
                return LanguageDetectionResult(
                    detected_language=ext_lang,
                    confidence=0.99,
                    detected_by="extension",
                    is_ambiguous=False,
                )

        # 2. Genuine diff header filename
        diff_lang = self.detect_from_diff_header(code)
        if diff_lang:
            return LanguageDetectionResult(
                detected_language=diff_lang,
                confidence=0.98,
                detected_by="diff_header",
                is_ambiguous=False,
            )

        # 3. Line-1 shebang
        shebang_lang = self.detect_from_shebang(code)
        if shebang_lang:
            return LanguageDetectionResult(
                detected_language=shebang_lang,
                confidence=0.95,
                detected_by="shebang",
                is_ambiguous=False,
            )

        sample = code[:_MAX_HEURISTIC_SCAN_BYTES]

        # 4. Strict JSON verification (rejects NaN/Infinity and bare Python list literals)
        stripped = sample.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]") and '"' in stripped
        ):
            try:
                parsed = json.loads(stripped, parse_constant=_reject_json_constants)
                if isinstance(parsed, (dict, list)):
                    return LanguageDetectionResult(
                        detected_language="json",
                        confidence=0.95,
                        detected_by="syntax_heuristic",
                        is_ambiguous=False,
                    )
            except Exception:
                pass

        # 5. Bounded syntax heuristic scoring
        scores: Dict[str, int] = {}
        for lang, patterns in self.PATTERNS.items():
            score = 0
            for regex, weight in patterns:
                matches = len(re.findall(regex, sample, re.MULTILINE))
                if matches > 0:
                    score += weight * min(matches, 3)
            if score > 0:
                scores[lang] = score

        if not scores:
            return LanguageDetectionResult(
                detected_language="text",
                confidence=0.3,
                detected_by="fallback",
                is_ambiguous=True,
            )

        sorted_candidates = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        top_lang, top_score = sorted_candidates[0]
        runner_up_score = sorted_candidates[1][1] if len(sorted_candidates) > 1 else 0
        score_diff = top_score - runner_up_score

        if top_score >= 6 and score_diff >= 3:
            confidence = 0.90
            is_ambiguous = False
        elif top_score >= 4:
            confidence = 0.75
            is_ambiguous = score_diff <= 1 and runner_up_score > 0
        else:
            confidence = 0.50
            is_ambiguous = True

        return LanguageDetectionResult(
            detected_language=top_lang,
            confidence=round(confidence, 2),
            detected_by="syntax_heuristic",
            is_ambiguous=is_ambiguous,
            candidate_scores=scores,
        )
