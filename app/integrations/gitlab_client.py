"""GitLab REST v4 API client (strictly HTTPS, SSRF-allowlisted, no redirects, advisory-only)."""

import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from app.integrations.models import InlineReviewComment, ReviewPublishResult, SCMProvider
from app.integrations.security import (
    changes_list_to_unified_diff,
    validate_repo_slug,
    validate_scm_base_url,
)

logger = logging.getLogger(__name__)


class GitLabClient:
    """Async client for GitLab MR diffs, inline discussion threads, and Auto-MR branches."""

    def __init__(
        self,
        *,
        access_token: str,
        api_base_url: str = "https://gitlab.com/api/v4",
        allowed_hosts: Optional[List[str]] = None,
        timeout_seconds: float = 20.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._access_token = access_token
        self.api_base_url = validate_scm_base_url(
            api_base_url, allowed_hosts or ["gitlab.com"]
        )
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def _headers(self) -> Dict[str, str]:
        return {"PRIVATE-TOKEN": self._access_token}

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            transport=self._transport,
        )

    def _encode_project(self, project_path: str) -> str:
        safe_slug = validate_repo_slug(project_path)
        return quote(safe_slug, safe="")

    async def get_mr_diff(
        self, project_path: str, mr_iid: int
    ) -> Tuple[str, Dict[str, str]]:
        """Fetches MR changes as unified diff text along with GitLab `diff_refs`."""
        encoded = self._encode_project(project_path)
        url = f"{self.api_base_url}/projects/{encoded}/merge_requests/{int(mr_iid)}/changes"
        async with self._client() as client:
            resp = await client.get(url, headers=self._headers())
            if resp.status_code != 200:
                raise RuntimeError(f"Failed to fetch GitLab MR changes (HTTP {resp.status_code})")
            data = resp.json()
            diff_text = changes_list_to_unified_diff(data.get("changes") or [])
            raw_refs = data.get("diff_refs") or {}
            diff_refs = {
                "base_sha": str(raw_refs.get("base_sha") or ""),
                "start_sha": str(raw_refs.get("start_sha") or ""),
                "head_sha": str(raw_refs.get("head_sha") or ""),
            }
            return diff_text, diff_refs

    async def post_mr_review(
        self,
        *,
        project_path: str,
        mr_iid: int,
        summary_body: str,
        verdict: str,
        comments: List[InlineReviewComment],
        diff_refs: Dict[str, str],
        skipped_unmapped: int = 0,
    ) -> ReviewPublishResult:
        """Posts MR summary note and inline diff discussion threads."""
        encoded = self._encode_project(project_path)
        notes_url = f"{self.api_base_url}/projects/{encoded}/merge_requests/{int(mr_iid)}/notes"
        disc_url = (
            f"{self.api_base_url}/projects/{encoded}/merge_requests/{int(mr_iid)}/discussions"
        )
        errors: List[str] = []
        summary_posted = False
        inline_posted = 0
        external_url: Optional[str] = None

        async with self._client() as client:
            note_resp = await client.post(
                notes_url, json={"body": summary_body}, headers=self._headers()
            )
            if note_resp.status_code in (200, 201):
                summary_posted = True
            else:
                errors.append(f"GitLab summary note HTTP {note_resp.status_code}")

            has_refs = all(diff_refs.get(k) for k in ("base_sha", "start_sha", "head_sha"))
            if has_refs:
                for c in comments[:50]:
                    pos_payload = {
                        "body": c.body,
                        "position": {
                            "position_type": "text",
                            "base_sha": diff_refs["base_sha"],
                            "start_sha": diff_refs["start_sha"],
                            "head_sha": diff_refs["head_sha"],
                            "old_path": c.path,
                            "new_path": c.path,
                            "new_line": c.line,
                        },
                    }
                    d_resp = await client.post(
                        disc_url, json=pos_payload, headers=self._headers()
                    )
                    if d_resp.status_code in (200, 201):
                        inline_posted += 1
                    else:
                        errors.append(
                            f"GitLab inline comment ({c.path}:{c.line}) HTTP {d_resp.status_code}"
                        )
            elif comments:
                skipped_unmapped += len(comments)

        event_label = "REQUEST_CHANGES" if verdict.upper() == "REQUEST_CHANGES" else "COMMENT"
        return ReviewPublishResult(
            provider=SCMProvider.GITLAB,
            repo_full_name=validate_repo_slug(project_path),
            number=int(mr_iid),
            inline_comments_posted=inline_posted,
            summary_posted=summary_posted,
            review_event=event_label,
            skipped_unmapped_findings=skipped_unmapped,
            external_url=external_url,
            errors=errors,
        )

    async def create_branch_commit_and_mr(
        self,
        *,
        project_path: str,
        base_branch: str,
        new_branch: str,
        files: Dict[str, str],
        commit_message: str,
        mr_title: str,
        mr_description: str,
        draft: bool = True,
    ) -> Dict[str, Any]:
        """Creates an isolated branch, commits file actions atomically, and opens a Draft MR."""
        encoded = self._encode_project(project_path)
        async with self._client() as client:
            commit_url = f"{self.api_base_url}/projects/{encoded}/repository/commits"
            actions = [
                {"action": "update", "file_path": path, "content": content}
                for path, content in files.items()
            ]
            c_resp = await client.post(
                commit_url,
                json={
                    "branch": new_branch,
                    "start_branch": base_branch,
                    "commit_message": commit_message,
                    "actions": actions,
                },
                headers=self._headers(),
            )
            if c_resp.status_code not in (200, 201):
                raise RuntimeError(f"Failed to commit GitLab Auto-MR branch (HTTP {c_resp.status_code})")

            title = f"Draft: {mr_title}" if draft and not mr_title.startswith("Draft:") else mr_title
            mr_url = f"{self.api_base_url}/projects/{encoded}/merge_requests"
            mr_resp = await client.post(
                mr_url,
                json={
                    "source_branch": new_branch,
                    "target_branch": base_branch,
                    "title": title,
                    "description": mr_description,
                },
                headers=self._headers(),
            )
            if mr_resp.status_code not in (200, 201):
                raise RuntimeError(f"Failed to open GitLab Draft MR (HTTP {mr_resp.status_code})")
            return mr_resp.json()
