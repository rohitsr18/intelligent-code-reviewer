"""Hardened Bitbucket Cloud REST client & HMAC-SHA256 webhook verifier."""

import hashlib
import hmac
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

_DEFAULT_ALLOWED_HOSTS = ("api.bitbucket.org",)
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def verify_bitbucket_webhook_signature(
    raw_body: bytes, signature_header: Optional[str], secret: str
) -> bool:
    """Constant-time verification of Bitbucket `X-Hub-Signature: sha256=<hex>`."""
    if not secret or not signature_header:
        return False
    hdr = signature_header.strip()
    if not hdr.lower().startswith("sha256="):
        return False
    provided = hdr[7:].strip().lower()
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided, expected)


def _validate_https_host(base_url: str, allowed_hosts: tuple) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in allowed_hosts:
        raise ValueError(f"Disallowed Bitbucket API host: {parsed.hostname!r}")
    return base_url.rstrip("/")


class BitbucketClient:
    """SSRF-safe, redirect-disabled Bitbucket Cloud PR review client."""

    def __init__(
        self,
        *,
        access_token: str,
        api_base_url: str = "https://api.bitbucket.org/2.0",
        allowed_hosts: tuple = _DEFAULT_ALLOWED_HOSTS,
        timeout: float = 10.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._token = access_token
        self._base = _validate_https_host(api_base_url, allowed_hosts)
        self._timeout = timeout
        self._transport = transport

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _repo_url(self, repo_full_name: str, pr_number: int) -> str:
        if not _SAFE_SLUG_RE.fullmatch(repo_full_name):
            raise ValueError("Invalid Bitbucket workspace/repo slug.")
        return f"{self._base}/repositories/{repo_full_name}/pullrequests/{int(pr_number)}"

    async def get_pr_diff(self, repo_full_name: str, pr_number: int) -> str:
        url = f"{self._repo_url(repo_full_name, pr_number)}/diff"
        async with httpx.AsyncClient(
            timeout=self._timeout, follow_redirects=False, transport=self._transport
        ) as client:
            resp = await client.get(url, headers=self._headers())
            resp.raise_for_status()
            return resp.text[:500_000]

    async def post_inline_comment(
        self,
        repo_full_name: str,
        pr_number: int,
        *,
        body: str,
        path: Optional[str] = None,
        line: Optional[int] = None,
    ) -> Dict[str, Any]:
        url = f"{self._repo_url(repo_full_name, pr_number)}/comments"
        payload: Dict[str, Any] = {"content": {"raw": body[:8000]}}
        if path and line and line > 0:
            payload["inline"] = {"path": path[:512], "to": int(line)}
        async with httpx.AsyncClient(
            timeout=self._timeout, follow_redirects=False, transport=self._transport
        ) as client:
            resp = await client.post(url, headers=self._headers(), json=payload)
            resp.raise_for_status()
            return resp.json()

    async def post_review_summary(
        self,
        repo_full_name: str,
        pr_number: int,
        *,
        summary: str,
        inline_comments: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        posted = 0
        await self.post_inline_comment(repo_full_name, pr_number, body=summary)
        for item in (inline_comments or [])[:50]:
            await self.post_inline_comment(
                repo_full_name,
                pr_number,
                body=str(item.get("body") or ""),
                path=item.get("path"),
                line=item.get("line"),
            )
            posted += 1
        return {"summary_posted": True, "inline_comments_posted": posted}
