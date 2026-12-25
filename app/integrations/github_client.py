"""GitHub App REST API client (strictly HTTPS, SSRF-allowlisted, no redirects, advisory-only)."""

import base64
import logging
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.integrations.models import InlineReviewComment, ReviewPublishResult, SCMProvider
from app.integrations.security import (
    generate_github_app_jwt,
    validate_repo_slug,
    validate_scm_base_url,
)

logger = logging.getLogger(__name__)


class GitHubAppClient:
    """Async client for GitHub App authentication, inline PR reviews, and Auto-PR branches."""

    def __init__(
        self,
        *,
        app_id: str,
        private_key_pem: str,
        api_base_url: str = "https://api.github.com",
        allowed_hosts: Optional[List[str]] = None,
        timeout_seconds: float = 20.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.app_id = app_id
        self._private_key_pem = private_key_pem
        self.api_base_url = validate_scm_base_url(api_base_url, allowed_hosts or ["api.github.com"])
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        self._token_lock = threading.Lock()
        self._installation_tokens: Dict[int, Tuple[str, float]] = {}

    def _headers(self, token: str, accept: str = "application/vnd.github+json") -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            transport=self._transport,
        )

    async def get_installation_token(self, installation_id: int) -> str:
        now = time.monotonic()
        with self._token_lock:
            cached = self._installation_tokens.get(installation_id)
            if cached and cached[1] > now + 120:
                return cached[0]

        app_jwt = generate_github_app_jwt(self.app_id, self._private_key_pem)
        url = f"{self.api_base_url}/app/installations/{int(installation_id)}/access_tokens"
        async with self._client() as client:
            resp = await client.post(url, headers=self._headers(app_jwt))
            if resp.status_code != 201:
                raise RuntimeError(
                    f"GitHub installation token exchange failed (HTTP {resp.status_code})"
                )
            data = resp.json()
            token = str(data.get("token") or "")
            if not token:
                raise RuntimeError("GitHub installation token response was empty")

        with self._token_lock:
            self._installation_tokens[installation_id] = (token, now + 3300.0)
        return token

    async def get_pr_diff(self, repo: str, pr_number: int, token: str) -> str:
        safe_repo = validate_repo_slug(repo)
        url = f"{self.api_base_url}/repos/{safe_repo}/pulls/{int(pr_number)}"
        async with self._client() as client:
            resp = await client.get(
                url,
                headers=self._headers(token, accept="application/vnd.github.v3.diff"),
            )
            if resp.status_code != 200:
                raise RuntimeError(f"Failed to fetch GitHub PR diff (HTTP {resp.status_code})")
            return resp.text

    async def post_pr_review(
        self,
        *,
        repo: str,
        pr_number: int,
        commit_sha: str,
        summary_body: str,
        verdict: str,
        comments: List[InlineReviewComment],
        token: str,
        skipped_unmapped: int = 0,
    ) -> ReviewPublishResult:
        """Posts batched inline comments + summary. Never emits an automated APPROVE event."""
        safe_repo = validate_repo_slug(repo)
        # Advisory-only policy: automated bots emit REQUEST_CHANGES or COMMENT, never APPROVE.
        gh_event = "REQUEST_CHANGES" if verdict.upper() == "REQUEST_CHANGES" else "COMMENT"
        payload: Dict[str, Any] = {
            "commit_id": commit_sha,
            "body": summary_body,
            "event": gh_event,
            "comments": [
                {
                    "path": c.path,
                    "line": c.line,
                    "side": c.side,
                    "body": c.body,
                }
                for c in comments[:50]
            ],
        }
        url = f"{self.api_base_url}/repos/{safe_repo}/pulls/{int(pr_number)}/reviews"
        async with self._client() as client:
            resp = await client.post(url, json=payload, headers=self._headers(token))
            if resp.status_code in (200, 201):
                body = resp.json() if resp.content else {}
                return ReviewPublishResult(
                    provider=SCMProvider.GITHUB,
                    repo_full_name=safe_repo,
                    number=int(pr_number),
                    inline_comments_posted=len(payload["comments"]),
                    summary_posted=True,
                    review_event=gh_event,
                    skipped_unmapped_findings=skipped_unmapped,
                    external_url=body.get("html_url") if isinstance(body, dict) else None,
                )
            logger.error(
                "GitHub PR review post failed repo=%s pr=%d status=%d",
                safe_repo,
                pr_number,
                resp.status_code,
            )
            return ReviewPublishResult(
                provider=SCMProvider.GITHUB,
                repo_full_name=safe_repo,
                number=int(pr_number),
                review_event=gh_event,
                skipped_unmapped_findings=skipped_unmapped,
                errors=[f"GitHub returned HTTP {resp.status_code}"],
            )

    async def create_branch_commit_and_pr(
        self,
        *,
        repo: str,
        base_branch: str,
        new_branch: str,
        files: Dict[str, str],
        commit_message: str,
        pr_title: str,
        pr_body: str,
        token: str,
        draft: bool = True,
    ) -> Dict[str, Any]:
        """Creates an isolated branch, commits updated files, and opens a Draft PR."""
        safe_repo = validate_repo_slug(repo)
        async with self._client() as client:
            # 1. Resolve base branch SHA
            ref_url = f"{self.api_base_url}/repos/{safe_repo}/git/ref/heads/{base_branch}"
            ref_resp = await client.get(ref_url, headers=self._headers(token))
            if ref_resp.status_code != 200:
                raise RuntimeError(
                    f"Failed to read base ref '{base_branch}' (HTTP {ref_resp.status_code})"
                )
            base_sha = ref_resp.json()["object"]["sha"]

            # 2. Create isolated feature branch
            create_ref_url = f"{self.api_base_url}/repos/{safe_repo}/git/refs"
            create_resp = await client.post(
                create_ref_url,
                json={"ref": f"refs/heads/{new_branch}", "sha": base_sha},
                headers=self._headers(token),
            )
            if create_resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"Failed to create branch '{new_branch}' (HTTP {create_resp.status_code})"
                )

            # 3. Update each file on the new branch
            for path, content in files.items():
                content_url = f"{self.api_base_url}/repos/{safe_repo}/contents/{path}"
                existing = await client.get(
                    content_url,
                    params={"ref": new_branch},
                    headers=self._headers(token),
                )
                put_payload: Dict[str, Any] = {
                    "message": commit_message,
                    "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
                    "branch": new_branch,
                }
                if existing.status_code == 200:
                    put_payload["sha"] = existing.json().get("sha")
                put_resp = await client.put(
                    content_url, json=put_payload, headers=self._headers(token)
                )
                if put_resp.status_code not in (200, 201):
                    raise RuntimeError(f"Failed to commit '{path}' (HTTP {put_resp.status_code})")

            # 4. Open Draft Pull Request (never auto-merged)
            pr_url = f"{self.api_base_url}/repos/{safe_repo}/pulls"
            pr_resp = await client.post(
                pr_url,
                json={
                    "title": pr_title,
                    "head": new_branch,
                    "base": base_branch,
                    "body": pr_body,
                    "draft": bool(draft),
                },
                headers=self._headers(token),
            )
            if pr_resp.status_code not in (200, 201):
                raise RuntimeError(f"Failed to open draft PR (HTTP {pr_resp.status_code})")
            return pr_resp.json()
