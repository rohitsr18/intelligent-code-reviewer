"""Jira ticket scope & acceptance-criteria verifier (offline analyzer + HTTPS Jira Cloud helper)."""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "when",
        "then",
        "into",
        "must",
        "should",
        "user",
        "users",
        "have",
        "been",
        "will",
        "your",
        "their",
        "there",
    }
)
_JIRA_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,15}-\d{1,7}$")


def _extract_tokens(text: str) -> set:
    return {
        tok
        for tok in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", (text or "").lower())
        if tok not in _STOPWORDS
    }


def evaluate_jira_scope(
    *,
    ticket_key: str,
    summary: str,
    description: str = "",
    acceptance_criteria: Optional[List[str]] = None,
    allowed_paths: Optional[List[str]] = None,
    changed_files: Optional[List[str]] = None,
    diff_text: str = "",
) -> Dict[str, Any]:
    """Compares changed files and diff hunks against Jira ticket acceptance criteria."""
    clean_key = (ticket_key or "").strip().upper()
    if not _JIRA_KEY_RE.fullmatch(clean_key):
        raise ValueError("Invalid Jira ticket key format (expected e.g. ENG-123).")

    files = [str(f).replace("\\", "/").lstrip("./") for f in (changed_files or [])[:200]]
    allowed = [str(p).replace("\\", "/").lstrip("./") for p in (allowed_paths or [])[:100]]
    criteria = [str(c).strip() for c in (acceptance_criteria or []) if str(c).strip()][:50]

    out_of_scope_files: List[str] = []
    if allowed:
        for f in files:
            if not any(f.startswith(prefix) or prefix in f for prefix in allowed):
                out_of_scope_files.append(f)

    diff_corpus = f"{' '.join(files)}\n{diff_text or ''}".lower()
    diff_tokens = _extract_tokens(diff_corpus)
    ticket_tokens = _extract_tokens(f"{summary} {description} {' '.join(criteria)}")

    overlap_tokens = sorted(ticket_tokens & diff_tokens)
    relevance_pct = (
        round((len(overlap_tokens) / len(ticket_tokens)) * 100.0, 2) if ticket_tokens else 100.0
    )

    covered: List[str] = []
    missing: List[str] = []
    for ac in criteria:
        ac_tokens = _extract_tokens(ac)
        if not ac_tokens or (ac_tokens & diff_tokens):
            covered.append(ac)
        else:
            missing.append(ac)

    scope_creep = bool(out_of_scope_files) or (bool(ticket_tokens) and relevance_pct < 20.0)
    status = "scope_creep" if scope_creep else ("incomplete" if missing else "aligned")
    return {
        "ticket_key": clean_key,
        "status": status,
        "scope_aligned": status == "aligned",
        "relevance_pct": relevance_pct,
        "matched_terms": overlap_tokens[:25],
        "covered_criteria": covered,
        "missing_criteria": missing,
        "out_of_scope_files": out_of_scope_files,
        "files_checked": len(files),
    }


async def fetch_jira_issue(
    *,
    jira_base_url: str,
    ticket_key: str,
    email: str,
    api_token: str,
    timeout: float = 8.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """Fetches a Jira Cloud issue strictly from HTTPS `*.atlassian.net` origins."""
    clean_key = (ticket_key or "").strip().upper()
    if not _JIRA_KEY_RE.fullmatch(clean_key):
        raise ValueError("Invalid Jira ticket key.")
    parsed = urlparse(jira_base_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host.endswith(".atlassian.net"):
        raise ValueError("Jira base URL must be an HTTPS *.atlassian.net origin.")
    url = f"{jira_base_url.rstrip('/')}/rest/api/3/issue/{clean_key}"
    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=False, transport=transport
    ) as client:
        resp = await client.get(
            url, auth=(email, api_token), headers={"Accept": "application/json"}
        )
        resp.raise_for_status()
        data = resp.json()
    fields = data.get("fields") or {}
    return {
        "ticket_key": clean_key,
        "summary": str(fields.get("summary") or ""),
        "status": str((fields.get("status") or {}).get("name") or ""),
    }
