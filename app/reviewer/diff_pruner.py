"""Intelligent Diff Pruner & Token Optimizer.

Automatically detects, classifies, and prunes generated lockfiles, minified bundles,
vendored directories (strict path-segment matching), and binary assets from git diffs,
while preserving source files and scanning pruned lockfiles for suspicious registry URLs.
"""

import re
from pathlib import PurePosixPath
from typing import List, Optional, Set, Tuple
from pydantic import BaseModel, Field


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


_SUSPICIOUS_LOCKFILE_URL_RE = re.compile(
    r"""(?i)^\+\s*.*(?:http://[^\s"']+|git\+(?:ssh|http)://[^\s"']+)"""
)


class DiffPruner:
    """Git differential parser and token optimization engine with path-segment matching."""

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

    NON_SOURCE_EXTENSIONS: Set[str] = {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".svg",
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

    # Matched ONLY against complete directory path segments (never substrings like 'rebuild/')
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
        self.custom_excludes = custom_exclude_patterns or []

    def should_prune_file(self, filename: str) -> Tuple[bool, Optional[str]]:
        """Determines if a file should be pruned from LLM evaluation."""
        clean_name = filename.strip().replace("\\", "/").lower()
        path_obj = PurePosixPath(clean_name)
        basename = path_obj.name
        dir_parts = path_obj.parts[:-1]

        # 1. Check lockfiles
        if basename in self.LOCKFILES:
            return True, "Lockfile (auto-generated dependency tree)"

        # 2. Check vendor/build directories by exact path segment only
        for part in dir_parts:
            if part in self.VENDOR_DIR_NAMES:
                return True, f"Vendored dependency in {part}"

        # 3. Check minified / compiled bundles
        for m_ext in self.MINIFIED_EXTENSIONS:
            if clean_name.endswith(m_ext):
                return True, f"Compiled / minified bundle ({m_ext})"

        # 4. Check binary & media assets
        for b_ext in self.NON_SOURCE_EXTENSIONS:
            if clean_name.endswith(b_ext):
                return True, f"Non-code media/asset ({b_ext})"

        # 5. Check custom user exclusions
        for pat in self.custom_excludes:
            if re.search(pat, clean_name):
                return True, f"Matches custom exclusion: {pat}"

        return False, None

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

        original_lines = raw_diff.splitlines()
        original_line_count = len(original_lines)

        file_chunks: List[Tuple[str, List[str]]] = []
        current_file: Optional[str] = None
        current_lines: List[str] = []

        diff_header_regex = re.compile(r"^diff --git a/(.*?) b/(.*)$")
        alt_header_regex = re.compile(r"^\+\+\+ b/(.*)$")

        for line in original_lines:
            match = diff_header_regex.match(line)
            if match:
                if current_file is not None:
                    file_chunks.append((current_file, current_lines))
                current_file = match.group(2)
                current_lines = [line]
                continue

            if current_file is None:
                alt_match = alt_header_regex.match(line)
                if alt_match:
                    current_file = alt_match.group(1)

            current_lines.append(line)

        if current_file is not None:
            file_chunks.append((current_file, current_lines))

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

        for fname, lines in file_chunks:
            should_prune, reason = self.should_prune_file(fname)
            if should_prune:
                pruned_files.append(
                    PrunedFileInfo(
                        filename=fname,
                        reason=reason or "Generated file",
                        line_count=len(lines),
                    )
                )
                # Still inspect added lines of lockfiles for insecure HTTP/git registry swaps
                basename = PurePosixPath(fname.replace("\\", "/").lower()).name
                if basename in self.LOCKFILES:
                    for ln in lines:
                        if _SUSPICIOUS_LOCKFILE_URL_RE.match(ln):
                            supply_chain_warnings.append(
                                f"Suspicious non-HTTPS or git registry URL added in lockfile '{fname}'"
                            )
                            break
            else:
                reviewed_files.append(fname)
                reviewed_chunks.extend(lines)

        clean_diff = "\n".join(reviewed_chunks).strip()
        pruned_line_count = len(clean_diff.splitlines()) if clean_diff else 0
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
