"""Intelligent Diff Pruner & Token Optimizer.

Uses the hardened shared git diff parser to prune lockfiles, minified bundles,
vendored directories (exact path segments), and binary assets — while refusing
to prune SVGs (XSS vector), symlinks, or renames from source files, and scanning
pruned lockfiles linearly for suspicious supply-chain URLs or integrity removals.
"""

import posixpath
import re
from pathlib import PurePosixPath
from typing import List, Optional, Pattern, Set, Tuple

from pydantic import BaseModel, Field

from app.reviewer.diff_utils import (
    ParsedDiffFile,
    split_lines_lf,
    split_unified_diff,
)


class PrunedFileInfo(BaseModel):
    filename: str
    reason: str
    line_count: int


class PrunedDiffResult(BaseModel):
    clean_diff: str
    total_files_count: int
    reviewed_files_count: int
    pruned_files_count: int
    reviewed_files: List[str] = Field(default_factory=list)
    pruned_files: List[PrunedFileInfo] = Field(default_factory=list)
    supply_chain_warnings: List[str] = Field(default_factory=list)
    original_line_count: int
    pruned_line_count: int
    estimated_tokens_saved: int
    reduction_percentage: float


# Linear URL scanner matching insecure or non-standard dependency sources (incl. file:/// & github:)
_LOCKFILE_SUSPICIOUS_URL_RE = re.compile(
    r"""(?i)(?:http://[^\s"'\\]+|git\+(?:ssh|http|https)://[^\s"'\\]+|git://[^\s"'\\]+|ssh://[^\s"'\\]+|ftp://[^\s"'\\]+|file:(?:///|\.\.?/)[^\s"'\\]*|"(?:github|link|portal):[^\s"']+)"""
)
_LOCKFILE_INTEGRITY_RE = re.compile(
    r"""(?i)(?:"integrity"\s*:\s*"(?:sha\d+-|md5-)|integrity\s+(?:sha\d+-|md5-)|integrity:\s*(?:sha\d+-|md5-)|checksum\s*=\s*"|h1:[A-Za-z0-9+/=]{20,})"""
)
_LOCKFILE_WEAK_HASH_RE = re.compile(r"(?i)(?:sha1-|md5-)")
_LOCKFILE_STRONG_HASH_RE = re.compile(r"(?i)sha(?:256|384|512)-")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_MAX_WARNINGS_PER_LOCKFILE = 10


def _decode_json_escapes_safe(line: str) -> str:
    """Best-effort decode of \\/ and \\uXXXX escapes inside lockfile lines."""
    decoded = line.replace("\\/", "/") if "\\/" in line else line
    if "\\u" not in decoded:
        return decoded
    try:
        return _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), decoded)
    except Exception:
        return decoded


class DiffPruner:
    """Git differential parser and token optimization engine."""

    LOCKFILES: Set[str] = {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pipfile.lock",
        "cargo.lock",
        "go.sum",
        "composer.lock",
        "gemfile.lock",
        "flake.lock",
    }

    MINIFIED_EXTENSIONS: Set[str] = {
        ".min.js",
        ".min.css",
        ".bundle.js",
        ".bundle.css",
        ".map",
        ".chunk.js",
        ".chunk.css",
    }

    # Note: .svg intentionally excluded because SVGs can contain executable <script> XSS payloads
    NON_SOURCE_EXTENSIONS: Set[str] = {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp4",
        ".mp3",
        ".exe",
        ".bin",
        ".so",
        ".dylib",
    }

    VENDOR_DIR_NAMES: Set[str] = {
        "node_modules",
        "vendor",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "bower_components",
        ".venv",
        "venv",
    }

    def __init__(self, custom_exclude_patterns: Optional[List[str]] = None) -> None:
        self._compiled_excludes: List[Tuple[str, Pattern[str]]] = []
        for pat in custom_exclude_patterns or []:
            self._compiled_excludes.append((pat, re.compile(pat)))

    def should_prune_file(self, filename: str) -> Tuple[bool, Optional[str]]:
        """Determines if a file path qualifies for pruning from LLM evaluation."""
        raw_name = filename.strip().replace("\\", "/")
        if not raw_name:
            return False, None
        # Refuse to prune path-traversal or protected CI/IaC paths (e.g. dist/../src/auth.py)
        if "/../" in raw_name or raw_name.startswith("../"):
            return False, None
        clean_name = posixpath.normpath(raw_name).lower()
        if clean_name in (".", "..") or clean_name.startswith("../"):
            return False, None
        path_obj = PurePosixPath(clean_name)
        basename = path_obj.name
        dir_parts = path_obj.parts[:-1]
        if any(p in (".github", ".circleci", "terraform", "k8s", "helm") for p in dir_parts):
            return False, None

        if basename in self.LOCKFILES:
            return True, "Lockfile (auto-generated dependency tree)"

        for part in dir_parts:
            if part in self.VENDOR_DIR_NAMES:
                return True, f"Vendored dependency in {part}"

        for m_ext in self.MINIFIED_EXTENSIONS:
            if clean_name.endswith(m_ext):
                return True, f"Compiled / minified bundle ({m_ext})"

        # Compiled Vite UI bundles emitted to services/*/static/assets/{website,admin,desktop}.{js,css}
        if (
            len(dir_parts) >= 2
            and dir_parts[-2:] == ("static", "assets")
            and basename
            in {"website.js", "website.css", "admin.js", "admin.css", "desktop.js", "desktop.css"}
        ):
            return True, f"Compiled frontend bundle ({clean_name})"

        for b_ext in self.NON_SOURCE_EXTENSIONS:
            if clean_name.endswith(b_ext):
                return True, f"Non-code media/asset ({b_ext})"

        for raw_pat, compiled in self._compiled_excludes:
            if compiled.search(clean_name):
                return True, f"Matches custom exclusion: {raw_pat}"

        return False, None

    def _should_prune_parsed(self, parsed: ParsedDiffFile) -> Tuple[bool, Optional[str]]:
        fname = parsed.display_path
        if not fname:
            return False, None

        # Never prune symlinks (mode 120000) — target swap can bypass review
        if parsed.is_symlink:
            return False, None

        # Always prune genuine git binary patches (covers .pkl, .wasm, .sqlite, .jar, .pyc)
        if parsed.is_binary:
            return True, "Binary patch"

        # Refuse to prune if renamed from an active source file into a pruned dir/extension
        if parsed.a_path and parsed.b_path and parsed.a_path != parsed.b_path:
            a_prune, _ = self.should_prune_file(parsed.a_path)
            b_prune, b_reason = self.should_prune_file(parsed.b_path)
            if not a_prune and b_prune:
                return False, None
            return b_prune, b_reason

        return self.should_prune_file(fname)

    def _scan_lockfile_warnings(self, fname: str, lines: List[str]) -> List[str]:
        warnings: List[str] = []
        removed_integrity = 0
        added_integrity = 0
        removed_strong = 0
        added_weak = 0
        for ln in lines:
            if ln.startswith("+") and not ln.startswith(("+++ b/", "+++ /dev/null")):
                decoded = _decode_json_escapes_safe(ln[1:])
                if _LOCKFILE_SUSPICIOUS_URL_RE.search(decoded):
                    warnings.append(
                        f"Suspicious non-HTTPS, git, ssh, or file dependency URL added in lockfile '{fname}'"
                    )
                    if len(warnings) >= _MAX_WARNINGS_PER_LOCKFILE:
                        break
                if _LOCKFILE_INTEGRITY_RE.search(decoded):
                    added_integrity += 1
                    if _LOCKFILE_WEAK_HASH_RE.search(decoded):
                        added_weak += 1
            elif ln.startswith("-") and not ln.startswith(("--- a/", "--- /dev/null")):
                decoded_rem = _decode_json_escapes_safe(ln[1:])
                if _LOCKFILE_INTEGRITY_RE.search(decoded_rem):
                    removed_integrity += 1
                    if _LOCKFILE_STRONG_HASH_RE.search(decoded_rem):
                        removed_strong += 1

        if removed_strong > 0 and added_weak > 0 and len(warnings) < _MAX_WARNINGS_PER_LOCKFILE:
            warnings.append(
                f"Lockfile '{fname}' downgraded strong integrity hash (sha256/384/512) to weak hash (sha1/md5)."
            )
        if removed_integrity > added_integrity and len(warnings) < _MAX_WARNINGS_PER_LOCKFILE:
            warnings.append(
                f"Lockfile '{fname}' removed {removed_integrity - added_integrity} integrity hash(es) without replacement."
            )
        return warnings

    def prune_diff(self, raw_diff: str) -> PrunedDiffResult:
        """Parses a unified git diff and strips generated, vendor, and lockfile blocks."""
        if not raw_diff or not raw_diff.strip():
            return PrunedDiffResult(
                clean_diff="",
                total_files_count=0,
                reviewed_files_count=0,
                pruned_files_count=0,
                original_line_count=0,
                pruned_line_count=0,
                estimated_tokens_saved=0,
                reduction_percentage=0.0,
            )

        original_lines = split_lines_lf(raw_diff)
        original_line_count = len(original_lines)
        file_chunks = split_unified_diff(raw_diff)

        if not file_chunks:
            return PrunedDiffResult(
                clean_diff=raw_diff,
                total_files_count=1,
                reviewed_files_count=1,
                pruned_files_count=0,
                reviewed_files=["raw_snippet"],
                original_line_count=original_line_count,
                pruned_line_count=original_line_count,
                estimated_tokens_saved=0,
                reduction_percentage=0.0,
            )

        reviewed_chunks: List[str] = []
        reviewed_files: List[str] = []
        pruned_files: List[PrunedFileInfo] = []
        supply_chain_warnings: List[str] = []

        for parsed in file_chunks:
            fname = parsed.display_path or "unknown"
            should_prune, reason = self._should_prune_parsed(parsed)
            if should_prune:
                pruned_files.append(
                    PrunedFileInfo(
                        filename=fname,
                        reason=reason or "Generated file",
                        line_count=len(parsed.lines),
                    )
                )
                basename = PurePosixPath(fname.strip().replace("\\", "/").lower()).name
                if basename in self.LOCKFILES:
                    supply_chain_warnings.extend(self._scan_lockfile_warnings(fname, parsed.lines))
            else:
                reviewed_files.append(fname)
                reviewed_chunks.extend(parsed.lines)

        clean_diff = "\n".join(reviewed_chunks).strip()
        pruned_line_count = len(split_lines_lf(clean_diff)) if clean_diff else 0
        lines_saved = max(0, original_line_count - pruned_line_count)
        estimated_tokens_saved = int(lines_saved * 9.5)
        reduction_pct = (
            round((lines_saved / original_line_count * 100.0), 1)
            if original_line_count > 0
            else 0.0
        )

        return PrunedDiffResult(
            clean_diff=clean_diff,
            total_files_count=len(file_chunks),
            reviewed_files_count=len(reviewed_files),
            pruned_files_count=len(pruned_files),
            reviewed_files=reviewed_files,
            pruned_files=pruned_files,
            supply_chain_warnings=supply_chain_warnings,
            original_line_count=original_line_count,
            pruned_line_count=pruned_line_count,
            estimated_tokens_saved=estimated_tokens_saved,
            reduction_percentage=reduction_pct,
        )
