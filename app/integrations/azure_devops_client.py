"""Hardened Azure DevOps Repos REST client & Service Hook token verifier."""

import hmac
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import httpx

_DEFAULT_ALLOWED_HOSTS = ("dev.azure.com",)
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def verify_azure_devops_webhook_token(provided_token: Optional[str], expected_secret: str) -> bool:
    """Constant-time verification of Azure DevOps Service Hook shared token."""
    if not expected_secret or not provided_token:
        return False
    return hmac.compare_digest(provided_token.strip(), expected_secret.strip())


def _validate_https_host(base_url: str, allowed_hosts: tuple) -> str:
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or (
        host not in allowed_hosts and not host.endswith(".visualstudio.com")
    ):
        raise ValueError(f"Disallowed Azure DevOps API host: {parsed.hostname!r}")
    return base_url.rstrip("/")


class AzureDevOpsClient:
    """SSRF-safe, redirect-disabled Azure DevOps PR thread client."""

    def __init__(
        self,
        *,
        pat_token: str,
        organization: str,
        api_base_url: str = "https://dev.azure.com",
        allowed_hosts: tuple = _DEFAULT_ALLOWED_HOSTS,
        timeout: float = 10.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        if not _SAFE_NAME_RE.fullmatch(organization):
            raise ValueError("Invalid Azure DevOps organization name.")
        self._pat = pat_token
        self._org = organization
        self._base = _validate_https_host(api_base_url, allowed_hosts)
        self._timeout = timeout
        self._transport = transport

    def _auth(self) -> tuple:
        return ("", self._pat)

    def _threads_url(self, project: str, repository: str, pr_id: int) -> str:
        if not _SAFE_NAME_RE.fullmatch(project) or not _SAFE_NAME_RE.fullmatch(repository):
            raise ValueError("Invalid Azure DevOps project or repository identifier.")
        return (
            f"{self._base}/{quote(self._org, safe='')}/{quote(project, safe='')}/_apis/git/"
            f"repositories/{quote(repository, safe='')}/pullRequests/{int(pr_id)}/threads"
            "?api-version=7.1"
        )

    async def post_pr_thread(
        self,
        project: str,
        repository: str,
        pr_id: int,
        *,
        body: str,
        file_path: Optional[str] = None,
        line: Optional[int] = None,
    ) -> Dict[str, Any]:
        url = self._threads_url(project, repository, pr_id)
        payload: Dict[str, Any] = {
            "comments": [{"parentCommentId": 0, "content": body[:8000], "commentType": 1}],
            "status": 1,
        }
        if file_path and line and line > 0:
            norm = file_path if file_path.startswith("/") else f"/{file_path}"
            payload["threadContext"] = {
                "filePath": norm[:512],
                "rightFileStart": {"line": int(line), "offset": 1},
                "rightFileEnd": {"line": int(line), "offset": 1},
            }
        async with httpx.AsyncClient(
            timeout=self._timeout, follow_redirects=False, transport=self._transport
        ) as client:
            resp = await client.post(url, auth=self._auth(), json=payload)
            resp.raise_for_status()
            return resp.json()

    async def post_review_summary(
        self,
        project: str,
        repository: str,
        pr_id: int,
        *,
        summary: str,
        inline_comments: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        await self.post_pr_thread(project, repository, pr_id, body=summary)
        posted = 0
        for item in (inline_comments or [])[:50]:
            await self.post_pr_thread(
                project,
                repository,
                pr_id,
                body=str(item.get("body") or ""),
                file_path=item.get("path"),
                line=item.get("line"),
            )
            posted += 1
        return {"summary_posted": True, "inline_comments_posted": posted}
