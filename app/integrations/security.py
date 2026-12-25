"""Security utilities for GitHub App & GitLab integrations.

Provides constant-time webhook signature/token verification, SSRF-safe host
allowlisting, PyCA cryptography RS256 GitHub App JWT signing, replay-window
delivery deduplication, diff-hunk line mapping for inline comments, and
injection-safe Markdown formatting.
"""

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import re
import threading
import time
from collections import OrderedDict
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from app.reviewer.diff_utils import split_lines_lf, split_unified_diff
from app.reviewer.models import ReviewAnalysisResult, ReviewFinding

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+\Z")
_BACKTICK_RUN_RE = re.compile(r"`+")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_MAX_GH_SUMMARY_CHARS = 60_000
_MAX_INLINE_BODY_CHARS = 7_500


def verify_github_webhook_signature(
    raw_body: bytes,
    signature_header: Optional[str],
    secret: str,
) -> bool:
    """Verifies GitHub X-Hub-Signature-256 header using constant-time HMAC-SHA256."""
    if not secret or not signature_header or not isinstance(raw_body, (bytes, bytearray)):
        return False
    header = signature_header.strip()
    if not header.startswith("sha256="):
        return False
    provided = header[7:].lower()
    if not _HEX64_RE.fullmatch(provided):
        return False
    expected = hmac.new(secret.encode("utf-8"), bytes(raw_body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided)


def verify_gitlab_webhook_token(
    token_header: Optional[str],
    secret: str,
) -> bool:
    """Verifies GitLab X-Gitlab-Token header using constant-time comparison."""
    if not secret or not token_header:
        return False
    return hmac.compare_digest(secret.strip(), token_header.strip())


def validate_scm_base_url(raw_url: str, allowed_hosts: List[str]) -> str:
    """Enforces HTTPS, no userinfo/query/fragment, allowlisted host, and blocks private IP literals."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("SCM base URL must be a non-empty string")
    candidate = raw_url.strip().rstrip("/")
    parsed = urlparse(candidate)
    if parsed.scheme.lower() != "https":
        raise ValueError("SCM base URL must use https://")
    if parsed.username or parsed.password:
        raise ValueError("SCM base URL must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("SCM base URL must not contain query or fragment components")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("SCM base URL is missing a hostname")

    # Block private/loopback/link-local/metadata IP literals to prevent SSRF
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            raise ValueError("SCM base URL must not target private or internal IP addresses")
    except ValueError as ip_err:
        if "must not target" in str(ip_err):
            raise

    allowset = {h.strip().lower() for h in (allowed_hosts or []) if h and h.strip()}
    if not allowset or hostname not in allowset:
        raise ValueError(f"SCM host '{hostname}' is not in the configured allowlist")
    return candidate


def validate_repo_slug(repo: str) -> str:
    """Validates owner/repo or nested GitLab group/subgroup/repo slugs safely."""
    if not repo or not isinstance(repo, str):
        raise ValueError("Repository slug must be non-empty")
    cleaned = repo.strip()
    if (
        len(cleaned) > 255
        or cleaned.startswith("-")
        or ".." in cleaned.split("/")
        or not _REPO_SLUG_RE.fullmatch(cleaned)
    ):
        raise ValueError("Invalid repository slug format")
    return cleaned


def is_repo_allowlisted(repo: str, allowed_repos: List[str]) -> bool:
    """Returns True only if repo matches the allowlist (empty allowlist denies in strict mode)."""
    if not allowed_repos:
        return False
    norm = repo.strip().lower()
    return any(entry.strip().lower() == norm for entry in allowed_repos if entry and entry.strip())


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_github_app_jwt(
    app_id: str,
    private_key_pem: str,
    *,
    ttl_seconds: int = 540,
    now_ts: Optional[int] = None,
) -> str:
    """Signs an RS256 GitHub App JWT using PyCA cryptography (max 600s TTL per GitHub spec)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    if not app_id or not str(app_id).strip():
        raise ValueError("GitHub App ID is required")
    if not private_key_pem or not private_key_pem.strip():
        raise ValueError("GitHub App private key PEM is required")

    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("GitHub App private key must be an RSA key for RS256 signing")

    bounded_ttl = max(60, min(int(ttl_seconds), 600))
    now = int(now_ts if now_ts is not None else time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {
        "iat": now - 60,
        "exp": now + bounded_ttl,
        "iss": str(app_id).strip(),
    }
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    signature = key.sign(
        signing_input.encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return f"{signing_input}.{_b64url(signature)}"


class DeliveryReplayGuard:
    """Thread-safe bounded LRU cache blocking duplicate webhook deliveries."""

    def __init__(self, max_entries: int = 4096, ttl_seconds: int = 86_400) -> None:
        self._max_entries = max(16, int(max_entries))
        self._ttl_seconds = max(60, int(ttl_seconds))
        self._lock = threading.Lock()
        self._seen: "OrderedDict[str, float]" = OrderedDict()

    def mark_if_new(self, delivery_key: str) -> bool:
        """Returns True if first time seen within TTL; False on replay/duplicate."""
        if not delivery_key:
            return False
        now = time.monotonic()
        with self._lock:
            cutoff = now - self._ttl_seconds
            while self._seen:
                _oldest_k, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts < cutoff:
                    self._seen.popitem(last=False)
                else:
                    break
            if delivery_key in self._seen:
                self._seen.move_to_end(delivery_key)
                return False
            self._seen[delivery_key] = now
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
            return True

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


def build_diff_added_line_map(raw_diff: str) -> Dict[str, Set[int]]:
    """Maps each target file path to the exact set of newly added/modified `b/` line numbers."""
    line_map: Dict[str, Set[int]] = {}
    for parsed in split_unified_diff(raw_diff):
        if parsed.is_deleted or not parsed.display_path:
            continue
        added_lines: Set[int] = set()
        line_no = 0
        in_hunk = False
        for ln in parsed.lines:
            hunk_m = _HUNK_RE.match(ln)
            if hunk_m:
                line_no = int(hunk_m.group(1))
                in_hunk = True
                continue
            if not in_hunk:
                continue
            if ln.startswith("+"):
                added_lines.add(line_no)
                line_no += 1
            elif ln.startswith(" ") or ln == "":
                line_no += 1
        if added_lines:
            line_map.setdefault(parsed.display_path, set()).update(added_lines)
    return line_map


def parse_finding_file_and_line(
    finding: ReviewFinding,
    default_file: Optional[str] = None,
) -> Tuple[Optional[str], Optional[int]]:
    """Extracts `[path/to/file.py]` prefix and `line_start` from a finding."""
    title = finding.title or ""
    path = default_file
    if title.startswith("[") and "]" in title:
        candidate = title[1 : title.index("]")].strip()
        if candidate and "/" in candidate or "." in candidate:
            path = candidate
    return path, finding.line_start


def _escape_md_text(value: object) -> str:
    return html.escape(str(value or ""), quote=True).replace("```", "'''")


def _single_line(value: object) -> str:
    return re.sub(r"[\r\n]+", " ", _escape_md_text(value)).strip()


def _safe_code_fence(text: str, lang: str = "") -> str:
    cleaned = str(text or "")
    runs = [len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(cleaned)]
    fence = "`" * max(3, (max(runs) + 1) if runs else 3)
    safe_lang = re.sub(r"[^a-zA-Z0-9_+#-]", "", lang or "")[:16]
    return f"{fence}{safe_lang}\n{cleaned}\n{fence}"


def _fix_label(finding: ReviewFinding) -> str:
    if finding.is_fix_valid is False:
        return "Suggested Fix (Syntax check failed — verify manually)"
    if finding.validation_method == "heuristic_delimiters":
        return "Suggested Fix (Delimiter-checked only — verify before applying)"
    if finding.is_fix_valid is True and finding.validation_method in ("ast", "json"):
        return "Suggested Fix (Syntax verified)"
    if finding.is_fix_valid is True:
        return "Suggested Fix (Unverified)"
    return "Suggested Fix (Unverified)"


def format_inline_comment_body(finding: ReviewFinding) -> str:
    """Formats an escaped, injection-safe inline PR/MR review comment."""
    sev = _single_line(finding.severity.value.upper())
    title = _single_line(finding.title)
    rule_part = f" (`{_single_line(finding.rule_id)}`)" if finding.rule_id else ""
    parts = [
        f"**[{sev}] {title}**{rule_part}",
        "",
        _escape_md_text(finding.description),
    ]
    if finding.impact:
        parts.extend(["", f"**Impact:** {_escape_md_text(finding.impact)}"])
    if finding.suggested_fix:
        parts.extend(["", f"*{_fix_label(finding)}:*", _safe_code_fence(finding.suggested_fix)])
    parts.extend(["", "*Advisory automated comment by Code Sarathi — human review required.*"])
    body = "\n".join(parts)
    if len(body) > _MAX_INLINE_BODY_CHARS:
        body = (
            body[: _MAX_INLINE_BODY_CHARS - 60]
            + "\n\n*(Comment truncated to fit provider limits.)*"
        )
    return body


def format_summary_body(
    result: ReviewAnalysisResult,
    *,
    redactions_count: int = 0,
    unmapped_count: int = 0,
    supply_chain_warnings: Optional[List[str]] = None,
) -> str:
    """Formats the top-level PR/MR review summary body safely."""
    score = max(0, min(100, int(result.overall_score)))
    verdict = _single_line(result.verdict or "COMMENT")
    lines = [
        "## Code Sarathi Automated Review",
        "",
        f"**Score:** `{score}/100` | **Advisory Verdict:** `{verdict}` | **Engine:** `{_single_line(result.model_used)}`",
        "",
        _escape_md_text(result.summary),
    ]
    if redactions_count > 0:
        lines.extend(
            [
                "",
                "> [!CAUTION]",
                f"> Pre-LLM DLP masked **{redactions_count}** sensitive pattern match(es) before AI review. Rotate any exposed credentials.",
            ]
        )
    if result.is_fallback:
        lines.extend(
            [
                "",
                "> [!WARNING]",
                "> Upstream AI was unavailable; deterministic local fallback checks were used.",
            ]
        )
    if result.is_truncated:
        lines.extend(
            [
                "",
                "> [!WARNING]",
                "> Output reached token limits and may be incomplete.",
            ]
        )
    if supply_chain_warnings:
        lines.extend(["", "> [!WARNING]", "> **Lockfile Supply-Chain Warnings:**"])
        for warn in supply_chain_warnings[:10]:
            lines.append(f"> - {_single_line(warn)}")
    if unmapped_count > 0:
        lines.extend(
            [
                "",
                f"*{unmapped_count} additional finding(s) did not map to a newly added hunk line and are noted in the full workbench report.*",
            ]
        )
    lines.extend(
        [
            "",
            "---",
            "*Automated advisory feedback only — Code Sarathi never auto-approves or auto-merges PRs.*",
        ]
    )
    body = "\n".join(lines)
    if len(body) > _MAX_GH_SUMMARY_CHARS:
        body = body[: _MAX_GH_SUMMARY_CHARS - 60] + "\n\n*(Summary truncated.)*"
    return body


def changes_list_to_unified_diff(changes: List[dict]) -> str:
    """Converts GitLab Merge Request `changes` JSON array into unified diff format."""
    parts: List[str] = []
    for entry in changes or []:
        if not isinstance(entry, dict):
            continue
        old_path = str(entry.get("old_path") or "").strip()
        new_path = str(entry.get("new_path") or old_path).strip()
        diff_body = str(entry.get("diff") or "")
        if not new_path or not diff_body:
            continue
        parts.append(f"diff --git a/{old_path or new_path} b/{new_path}")
        if entry.get("new_file"):
            parts.append("new file mode 100644")
            parts.append("--- /dev/null")
        else:
            parts.append(f"--- a/{old_path or new_path}")
        if entry.get("deleted_file"):
            parts.append("+++ /dev/null")
        else:
            parts.append(f"+++ b/{new_path}")
        parts.extend(split_lines_lf(diff_body))
    return "\n".join(parts)
