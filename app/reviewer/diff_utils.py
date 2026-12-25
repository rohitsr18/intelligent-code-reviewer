"""Shared, hardened unified git diff parser and line utilities.

Handles C-quoted git paths (with spaces, quotes, octal escapes), renames,
symlinks, binary patch markers, plain repeated `---`/`+++` headers, CRLF/LF
boundaries (never splitting on Unicode line separators), and hunk-aware target
line extraction without dropping legitimate `++counter;` lines.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_PLAIN_MINUS_RE = re.compile(r"^--- (.+?)(?:\t.*)?$")
_PLAIN_PLUS_RE = re.compile(r"^\+\+\+ (.+?)(?:\t.*)?$")
_GIT_METADATA_PREFIXES = (
    "index ",
    "old mode ",
    "new mode ",
    "new file mode ",
    "deleted file mode ",
    "similarity index ",
    "dissimilarity index ",
    "copy from ",
    "copy to ",
    "rename from ",
    "rename to ",
    "\\ No newline",
)


@dataclass
class ParsedDiffFile:
    a_path: Optional[str] = None
    b_path: Optional[str] = None
    lines: List[str] = field(default_factory=list)
    is_new: bool = False
    is_deleted: bool = False
    is_binary: bool = False
    is_symlink: bool = False
    file_mode: Optional[str] = None
    rename_from: Optional[str] = None
    rename_to: Optional[str] = None

    @property
    def display_path(self) -> str:
        return (self.b_path or self.rename_to or self.a_path or self.rename_from or "").strip()


def split_lines_lf(text: str) -> List[str]:
    """Splits strictly on LF or CRLF (matches git diff boundaries)."""
    if not text:
        return []
    return re.split(r"\r?\n", text)


def unquote_git_path(raw: str) -> str:
    """Decodes a C-quoted git path (including octal UTF-8 escapes) if quoted."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out = bytearray()
        i = 0
        n = len(inner)
        escape_map = {
            "n": ord("\n"),
            "r": ord("\r"),
            "t": ord("\t"),
            "b": ord("\b"),
            "f": ord("\f"),
            "\\": ord("\\"),
            '"': ord('"'),
        }
        while i < n:
            ch = inner[i]
            if ch == "\\" and i + 1 < n:
                nxt = inner[i + 1]
                if (
                    nxt in "0123"
                    and i + 3 < n
                    and all(c in "01234567" for c in inner[i + 1 : i + 4])
                ):
                    byte_val = int(inner[i + 1 : i + 4], 8)
                    if 0 <= byte_val <= 255:
                        out.append(byte_val)
                        i += 4
                        continue
                if nxt in escape_map:
                    out.append(escape_map[nxt])
                    i += 2
                    continue
            out.extend(ch.encode("utf-8"))
            i += 1
        return out.decode("utf-8", errors="replace")
    return s


def _strip_ab_prefix(path: str) -> Optional[str]:
    cleaned = unquote_git_path(path)
    if cleaned == "/dev/null":
        return None
    if cleaned.startswith(("a/", "b/")):
        return cleaned[2:]
    return cleaned


def _consume_token(text: str, start: int) -> Tuple[Optional[str], int]:
    """Reads either a double-quoted C string token or a whitespace-delimited token."""
    n = len(text)
    i = start
    while i < n and text[i] == " ":
        i += 1
    if i >= n:
        return None, n
    if text[i] == '"':
        j = i + 1
        while j < n:
            if text[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if text[j] == '"':
                return text[i : j + 1], j + 1
            j += 1
        return text[i:], n
    return None, i


def parse_diff_git_header(line: str) -> Optional[Tuple[Optional[str], Optional[str]]]:
    """Parses `diff --git` header safely for quoted, unquoted, and spaced paths."""
    if not line.startswith("diff --git "):
        return None
    rest = line[len("diff --git ") :].strip()
    if not rest:
        return None

    # Handle quoted paths (either or both quoted)
    if rest.startswith('"'):
        tok1, idx = _consume_token(rest, 0)
        if tok1 is None:
            return None
        tok2_rest = rest[idx:].lstrip()
        if tok2_rest.startswith('"'):
            tok2, _ = _consume_token(tok2_rest, 0)
            return _strip_ab_prefix(tok1), _strip_ab_prefix(tok2 or tok1)
        return _strip_ab_prefix(tok1), _strip_ab_prefix(tok2_rest)

    # Handle unquoted a/path paired with quoted "b/path"
    if not rest.startswith('"') and ' "b/' in rest:
        left_raw, right_raw = rest.split(' "b/', 1)
        return _strip_ab_prefix(left_raw), _strip_ab_prefix('"b/' + right_raw)

    # Unquoted: check midpoint equality first (handles `a/src/my file.py b/src/my file.py`)
    sep_token = " b/"
    candidates = []
    pos = rest.find(sep_token)
    while pos != -1:
        left = rest[:pos]
        right = rest[pos + 1 :]
        if left.startswith("a/") and right.startswith("b/"):
            left_p = left[2:]
            right_p = right[2:]
            if left_p == right_p:
                return left_p, right_p
            candidates.append((left_p, right_p))
        pos = rest.find(sep_token, pos + 1)

    if len(candidates) == 1:
        return candidates[0]
    # Ambiguous multi-" b/" header: return last split and let ---/+++/rename headers override
    if candidates:
        return candidates[-1]
    return None, None


def is_unified_diff(text: str) -> bool:
    """Returns True only when text contains recognizable unified diff structure."""
    if not text:
        return False
    if text.startswith("diff --git ") or "\ndiff --git " in text:
        return True
    if re.search(r"(?:^|\n)@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", text):
        return True
    if re.search(
        r'(?:^|\n)--- (?:a/|/dev/null|"[^"\n]*")[^\n]*\r?\n\+\+\+ (?:b/|/dev/null|"[^"\n]*")', text
    ):
        return True
    return False


def split_unified_diff(raw_diff: str) -> List[ParsedDiffFile]:
    """Splits a unified git diff (with or without `diff --git`) into ParsedDiffFile entries."""
    lines = split_lines_lf(raw_diff)
    if not lines:
        return []

    files: List[ParsedDiffFile] = []
    current: Optional[ParsedDiffFile] = None
    has_git_headers = any(ln.startswith("diff --git ") for ln in lines)

    def _flush() -> None:
        nonlocal current
        if current is not None:
            if not current.b_path and not current.is_deleted and current.rename_to:
                current.b_path = current.rename_to
            files.append(current)
            current = None

    i = 0
    n = len(lines)
    seen_hunk = False
    while i < n:
        ln = lines[i]

        if ln.startswith("diff --git "):
            _flush()
            seen_hunk = False
            parsed_hdr = parse_diff_git_header(ln)
            a_p, b_p = parsed_hdr if parsed_hdr else (None, None)
            current = ParsedDiffFile(a_path=a_p, b_path=b_p, lines=[ln])
            i += 1
            continue

        # Handle plain repeated `---` / `+++` boundaries when `diff --git` is absent
        if (
            not has_git_headers
            and ln.startswith("--- ")
            and i + 1 < n
            and lines[i + 1].startswith("+++ ")
        ):
            m_minus = _PLAIN_MINUS_RE.match(ln)
            m_plus = _PLAIN_PLUS_RE.match(lines[i + 1])
            if m_minus and m_plus:
                _flush()
                seen_hunk = False
                a_p = _strip_ab_prefix(m_minus.group(1))
                b_p = _strip_ab_prefix(m_plus.group(1))
                current = ParsedDiffFile(
                    a_path=a_p,
                    b_path=b_p,
                    is_new=(a_p is None),
                    is_deleted=(b_p is None),
                    lines=[ln, lines[i + 1]],
                )
                i += 2
                continue

        if current is None:
            i += 1
            continue

        current.lines.append(ln)

        if ln.startswith("@@ "):
            seen_hunk = True
            i += 1
            continue

        # Ignore metadata-like lines inside/after hunk bodies to prevent header spoofing
        if seen_hunk:
            i += 1
            continue

        if ln.startswith("new file mode "):
            current.is_new = True
            mode = ln.split()[-1]
            current.file_mode = mode
            if mode == "120000":
                current.is_symlink = True
        elif ln.startswith("deleted file mode "):
            current.is_deleted = True
            mode = ln.split()[-1]
            current.file_mode = mode
            if mode == "120000":
                current.is_symlink = True
        elif ln.startswith(("old mode ", "new mode ")):
            mode = ln.split()[-1]
            current.file_mode = mode
            if mode == "120000":
                current.is_symlink = True
        elif ln.startswith("index "):
            parts = ln.split()
            if len(parts) >= 3 and parts[-1] == "120000":
                current.is_symlink = True
                current.file_mode = "120000"
        elif ln.startswith(("rename from ", "copy from ")):
            prefix_len = len("rename from ") if ln.startswith("rename from ") else len("copy from ")
            current.rename_from = unquote_git_path(ln[prefix_len:])
            current.a_path = current.rename_from
        elif ln.startswith(("rename to ", "copy to ")):
            prefix_len = len("rename to ") if ln.startswith("rename to ") else len("copy to ")
            current.rename_to = unquote_git_path(ln[prefix_len:])
            current.b_path = current.rename_to
        elif ln.startswith("GIT binary patch") or (
            ln.startswith("Binary files ") and ln.endswith(" differ")
        ):
            current.is_binary = True
        elif ln.startswith("--- "):
            m_minus = _PLAIN_MINUS_RE.match(ln)
            if m_minus:
                a_p = _strip_ab_prefix(m_minus.group(1))
                if a_p is None:
                    current.is_new = True
                else:
                    current.a_path = a_p
        elif ln.startswith("+++ "):
            m_plus = _PLAIN_PLUS_RE.match(ln)
            if m_plus:
                b_p = _strip_ab_prefix(m_plus.group(1))
                if b_p is None:
                    current.is_deleted = True
                else:
                    current.b_path = b_p

        i += 1

    _flush()
    return files


def extract_added_lines(lines: List[str]) -> List[str]:
    """Returns added diff lines (without leading `+`) without dropping `++counter;`."""
    added: List[str] = []
    in_hunk = False
    for ln in lines:
        if ln.startswith("@@ "):
            in_hunk = True
            continue
        if ln.startswith("diff --git "):
            in_hunk = False
            continue
        if not in_hunk and ln.startswith(("+++ ", "--- ")):
            continue
        if ln.startswith("+"):
            if not in_hunk and ln.startswith(("+++ b/", "+++ /dev/null")):
                continue
            added.append(ln[1:])
    return added


def extract_target_lines_with_numbers(lines: List[str]) -> List[Tuple[int, str]]:
    """Extracts reconstructed target-file lines with accurate `b/` line numbers."""
    result: List[Tuple[int, str]] = []
    line_no = 0
    in_hunk = False
    for ln in lines:
        if ln.startswith("diff --git "):
            in_hunk = False
            continue
        hunk_m = _HUNK_HEADER_RE.match(ln)
        if hunk_m:
            line_no = int(hunk_m.group(1))
            in_hunk = True
            continue
        if any(ln.startswith(pref) for pref in _GIT_METADATA_PREFIXES):
            continue
        if not in_hunk:
            if ln.startswith(("--- ", "+++ ")):
                continue
            continue
        if ln.startswith("-"):
            continue
        if ln.startswith(("+", " ")):
            result.append((line_no, ln[1:]))
            line_no += 1
        elif ln == "":
            result.append((line_no, ""))
            line_no += 1
    return result
