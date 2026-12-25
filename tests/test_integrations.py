import base64
import hashlib
import hmac
import json
from unittest.mock import patch

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from httpx import AsyncClient

from app.api.v1.integrations import get_integration_service
from app.core.config import Settings
from app.integrations.github_client import GitHubAppClient
from app.integrations.gitlab_client import GitLabClient
from app.integrations.models import InlineReviewComment
from app.integrations.security import (
    DeliveryReplayGuard,
    build_diff_added_line_map,
    changes_list_to_unified_diff,
    format_summary_body,
    generate_github_app_jwt,
    is_repo_allowlisted,
    validate_repo_slug,
    validate_scm_base_url,
    verify_github_webhook_signature,
    verify_gitlab_webhook_token,
)
from app.integrations.service import IntegrationService, _map_findings_to_inline_comments
from app.main import app
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)


def _make_ephemeral_rsa_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return key, pem


def test_webhook_signatures_and_replay_guard():
    body = b'{"action":"opened"}'
    secret = "test-webhook-secret"
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert verify_github_webhook_signature(body, sig, secret) is True
    assert verify_github_webhook_signature(body, sig, "wrong") is False
    assert verify_github_webhook_signature(body, "sha1=abc", secret) is False
    assert verify_github_webhook_signature(body, "sha256=" + ("z" * 64), secret) is False
    assert verify_github_webhook_signature(body, None, secret) is False

    assert verify_gitlab_webhook_token("gl-secret", "gl-secret") is True
    assert verify_gitlab_webhook_token("wrong", "gl-secret") is False
    assert verify_gitlab_webhook_token("", "gl-secret") is False

    guard = DeliveryReplayGuard(max_entries=16, ttl_seconds=60)
    assert guard.mark_if_new("gh:d1") is True
    assert guard.mark_if_new("gh:d1") is False
    assert guard.mark_if_new("gh:d2") is True
    assert guard.mark_if_new("") is False
    guard.clear()
    assert guard.mark_if_new("gh:d1") is True


def test_ssrf_url_and_repo_slug_validation():
    assert (
        validate_scm_base_url("https://api.github.com/", ["api.github.com"])
        == "https://api.github.com"
    )
    assert (
        validate_scm_base_url("https://gitlab.example.org/api/v4", ["gitlab.example.org"])
        == "https://gitlab.example.org/api/v4"
    )

    for bad_url in (
        "http://api.github.com",
        "https://user:pass@api.github.com",
        "https://api.github.com?x=1",
        "https://evil.example.com",
        "https://127.0.0.1",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1",
    ):
        with pytest.raises(ValueError):
            validate_scm_base_url(
                bad_url, ["api.github.com", "127.0.0.1", "169.254.169.254", "10.0.0.1"]
            )

    assert validate_repo_slug("org/repo") == "org/repo"
    assert validate_repo_slug("org/subgroup/repo") == "org/subgroup/repo"
    for bad_slug in ("onlyone", "../evil", "org/../repo", "-bad/repo", "org/repo;rm"):
        with pytest.raises(ValueError):
            validate_repo_slug(bad_slug)

    assert is_repo_allowlisted("Org/Repo", ["org/repo"]) is True
    assert is_repo_allowlisted("org/repo", []) is False


def test_github_app_jwt_rs256_signature_verifies():
    priv_key, pem = _make_ephemeral_rsa_pem()
    token = generate_github_app_jwt("12345", pem, ttl_seconds=900, now_ts=1_700_000_000)
    h_b64, p_b64, s_b64 = token.split(".")

    def pad(s: str) -> str:
        return s + "=" * (-len(s) % 4)

    header = json.loads(base64.urlsafe_b64decode(pad(h_b64)))
    payload = json.loads(base64.urlsafe_b64decode(pad(p_b64)))
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert payload["iss"] == "12345"
    assert payload["exp"] - 1_700_000_000 == 600  # clamped to max 600s

    priv_key.public_key().verify(
        base64.urlsafe_b64decode(pad(s_b64)),
        f"{h_b64}.{p_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def test_diff_line_mapping_and_safe_markdown_formatting():
    raw_diff = (
        "diff --git a/src/auth.py b/src/auth.py\n"
        "--- a/src/auth.py\n"
        "+++ b/src/auth.py\n"
        "@@ -1,2 +1,4 @@\n"
        " import os\n"
        "+def login(cmd):\n"
        "+    return eval(cmd)\n"
        " # end\n"
    )
    added_map = build_diff_added_line_map(raw_diff)
    assert added_map == {"src/auth.py": {2, 3}}

    findings = [
        ReviewFinding(
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.CRITICAL,
            title="[src/auth.py] Dynamic\nEval",
            description="<script>alert(1)</script>",
            line_start=3,
            rule_id="SEC-001",
            suggested_fix="```\nast.literal_eval(cmd)\n```",
            is_fix_valid=True,
            validation_method="heuristic_delimiters",
            syntax_confidence=0.65,
        ),
        ReviewFinding(
            category=FindingCategory.STYLE,
            severity=FindingSeverity.LOW,
            title="[src/auth.py] Unchanged line note",
            description="Should skip",
            line_start=99,
        ),
    ]
    comments, skipped = _map_findings_to_inline_comments(findings, added_map)
    assert len(comments) == 1
    assert skipped == 1
    assert comments[0].line == 3
    assert "<script>" not in comments[0].body
    assert "Delimiter-checked only" in comments[0].body
    assert "````" in comments[0].body

    summary = format_summary_body(
        ReviewAnalysisResult(overall_score=45, summary="Found eval", verdict="REQUEST_CHANGES"),
        redactions_count=1,
        unmapped_count=1,
        supply_chain_warnings=["http://evil.example/pkg.tgz"],
    )
    assert "Pre-LLM DLP masked **1**" in summary
    assert "Supply-Chain Warnings" in summary
    assert "never auto-approves" in summary


@pytest.mark.asyncio
async def test_github_and_gitlab_clients_with_mock_transport():
    _, pem = _make_ephemeral_rsa_pem()
    seen_gh = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        seen_gh.append(
            (request.method, request.url.path, request.content.decode("utf-8", errors="ignore"))
        )
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json={"token": "inst-tok-123"})
        if request.method == "GET" and request.url.path.endswith("/pulls/7"):
            return httpx.Response(
                200,
                text=(
                    "diff --git a/app.py b/app.py\n"
                    "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,2 @@\n+x = eval(u)\n"
                ),
            )
        if request.url.path.endswith("/pulls/7/reviews"):
            return httpx.Response(
                201, json={"html_url": "https://github.com/org/repo/pull/7#review"}
            )
        return httpx.Response(404)

    gh_client = GitHubAppClient(
        app_id="42",
        private_key_pem=pem,
        transport=httpx.MockTransport(gh_handler),
    )
    tok = await gh_client.get_installation_token(99)
    assert tok == "inst-tok-123"
    # Second call served from cache
    assert await gh_client.get_installation_token(99) == "inst-tok-123"
    assert sum(1 for _, p, _ in seen_gh if p.endswith("/access_tokens")) == 1

    # APPROVE must be downgraded to COMMENT (advisory-only invariant)
    pub = await gh_client.post_pr_review(
        repo="org/repo",
        pr_number=7,
        commit_sha="abcdef1234567",
        summary_body="summary",
        verdict="APPROVE",
        comments=[InlineReviewComment(path="app.py", line=1, body="check")],
        token=tok,
    )
    assert pub.review_event == "COMMENT"
    assert pub.inline_comments_posted == 1
    assert pub.external_url.startswith("https://github.com/")

    def gl_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/changes"):
            return httpx.Response(
                200,
                json={
                    "changes": [
                        {
                            "old_path": "main.py",
                            "new_path": "main.py",
                            "diff": "@@ -1,1 +1,2 @@\n+y = eval(z)\n",
                        }
                    ],
                    "diff_refs": {"base_sha": "aaa", "start_sha": "bbb", "head_sha": "ccc"},
                },
            )
        if request.url.path.endswith("/notes"):
            return httpx.Response(201, json={"id": 1})
        if request.url.path.endswith("/discussions"):
            return httpx.Response(201, json={"id": 2})
        return httpx.Response(404)

    gl_client = GitLabClient(
        access_token="gl-tok",
        transport=httpx.MockTransport(gl_handler),
    )
    diff_text, refs = await gl_client.get_mr_diff("org/sub/repo", 12)
    assert "diff --git a/main.py b/main.py" in diff_text
    assert refs["head_sha"] == "ccc"
    gl_pub = await gl_client.post_mr_review(
        project_path="org/sub/repo",
        mr_iid=12,
        summary_body="summary",
        verdict="REQUEST_CHANGES",
        comments=[InlineReviewComment(path="main.py", line=1, body="eval risk")],
        diff_refs=refs,
    )
    assert gl_pub.summary_posted is True
    assert gl_pub.inline_comments_posted == 1
    assert changes_list_to_unified_diff(
        [{"new_path": "a.py", "new_file": True, "diff": "@@ -0,0 +1 @@\n+x=1"}]
    ).startswith("diff --git")


@pytest.mark.asyncio
async def test_webhook_endpoints_security_and_end_to_end(async_client: AsyncClient):
    # Disabled by default -> fail closed 503
    res_disabled = await async_client.post("/api/v1/integrations/webhooks/github", content=b"{}")
    assert res_disabled.status_code == 503
    res_gl_disabled = await async_client.post("/api/v1/integrations/webhooks/gitlab", content=b"{}")
    assert res_gl_disabled.status_code == 503

    status_res = await async_client.get("/api/v1/integrations/status")
    assert status_res.status_code == 200
    assert status_res.json()["github_app_enabled"] is False

    _, pem = _make_ephemeral_rsa_pem()
    cfg = Settings(
        ENVIRONMENT="test",
        GITHUB_APP_ENABLED=True,
        GITHUB_APP_ID="101",
        GITHUB_APP_PRIVATE_KEY_PEM=pem,
        GITHUB_WEBHOOK_SECRET="gh-wh-secret",
        GITHUB_ALLOWED_REPOS=["org/repo"],
        GITLAB_INTEGRATION_ENABLED=True,
        GITLAB_ACCESS_TOKEN="gl-tok",
        GITLAB_WEBHOOK_SECRET="gl-wh-secret",
        GITLAB_ALLOWED_PROJECTS=["org/repo"],
    )

    def gh_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json={"token": "tok"})
        if request.method == "GET":
            return httpx.Response(
                200,
                text="diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,2 @@\n+def f(x):\n+    return eval(x)\n",
            )
        return httpx.Response(201, json={"html_url": "https://github.com/org/repo/pull/5"})

    def gl_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/changes"):
            return httpx.Response(
                200,
                json={
                    "changes": [
                        {
                            "old_path": "app.py",
                            "new_path": "app.py",
                            "diff": "@@ -1,1 +1,2 @@\n+return eval(x)\n",
                        }
                    ],
                    "diff_refs": {"base_sha": "a", "start_sha": "b", "head_sha": "c"},
                },
            )
        return httpx.Response(201, json={"id": 1})

    svc = IntegrationService(
        settings=cfg,
        github_client=GitHubAppClient(
            app_id="101", private_key_pem=pem, transport=httpx.MockTransport(gh_handler)
        ),
        gitlab_client=GitLabClient(
            access_token="gl-tok", transport=httpx.MockTransport(gl_handler)
        ),
    )
    app.dependency_overrides[get_integration_service] = lambda: svc
    try:
        with patch("app.api.v1.integrations.get_settings", return_value=cfg):
            payload = json.dumps(
                {
                    "action": "opened",
                    "installation": {"id": 77},
                    "repository": {"full_name": "org/repo"},
                    "pull_request": {
                        "number": 5,
                        "title": "Add helper",
                        "head": {
                            "sha": "abcdef123456",
                            "ref": "feat",
                            "repo": {"full_name": "org/repo", "fork": False},
                        },
                        "base": {"sha": "111111111111", "ref": "main"},
                    },
                }
            ).encode("utf-8")

            # Invalid signature -> 401
            bad_sig = await async_client.post(
                "/api/v1/integrations/webhooks/github",
                content=payload,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "del-1",
                    "X-Hub-Signature-256": "sha256=" + "0" * 64,
                },
            )
            assert bad_sig.status_code == 401

            good_sig = "sha256=" + hmac.new(b"gh-wh-secret", payload, hashlib.sha256).hexdigest()
            ok_res = await async_client.post(
                "/api/v1/integrations/webhooks/github",
                content=payload,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "del-1",
                    "X-Hub-Signature-256": good_sig,
                },
            )
            assert ok_res.status_code == 200
            assert ok_res.json()["status"] == "processed"
            assert ok_res.json()["publish_result"]["summary_posted"] is True

            # Replay rejected as duplicate
            dup_res = await async_client.post(
                "/api/v1/integrations/webhooks/github",
                content=payload,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "del-1",
                    "X-Hub-Signature-256": good_sig,
                },
            )
            assert dup_res.status_code == 200
            assert dup_res.json()["status"] == "duplicate"

            # GitLab webhook end-to-end
            gl_payload = json.dumps(
                {
                    "object_attributes": {
                        "action": "open",
                        "iid": 9,
                        "title": "MR title",
                        "source_project_id": 1,
                        "target_project_id": 1,
                        "source_branch": "feat",
                        "target_branch": "main",
                        "last_commit": {"id": "deadbeef1234"},
                    },
                    "project": {"path_with_namespace": "org/repo"},
                }
            ).encode("utf-8")
            gl_bad = await async_client.post(
                "/api/v1/integrations/webhooks/gitlab",
                content=gl_payload,
                headers={
                    "X-Gitlab-Event": "Merge Request Hook",
                    "X-Gitlab-Token": "wrong",
                    "X-Gitlab-Event-UUID": "gl-1",
                },
            )
            assert gl_bad.status_code == 401

            gl_ok = await async_client.post(
                "/api/v1/integrations/webhooks/gitlab",
                content=gl_payload,
                headers={
                    "X-Gitlab-Event": "Merge Request Hook",
                    "X-Gitlab-Token": "gl-wh-secret",
                    "X-Gitlab-Event-UUID": "gl-1",
                },
            )
            assert gl_ok.status_code == 200
            assert gl_ok.json()["status"] == "processed"
            assert gl_ok.json()["publish_result"]["summary_posted"] is True

            # Malformed webhook metadata & non-object JSON return 400 (never unhandled 500)
            bad_gh_meta = b'{"action":"opened"}'
            bad_gh_sig = (
                "sha256=" + hmac.new(b"gh-wh-secret", bad_gh_meta, hashlib.sha256).hexdigest()
            )
            r_gh_400 = await async_client.post(
                "/api/v1/integrations/webhooks/github",
                content=bad_gh_meta,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "del-bad-meta",
                    "X-Hub-Signature-256": bad_gh_sig,
                },
            )
            assert r_gh_400.status_code == 400

            r_gl_400 = await async_client.post(
                "/api/v1/integrations/webhooks/gitlab",
                content=b'{"object_attributes":{"action":"update"}}',
                headers={
                    "X-Gitlab-Event": "Merge Request Hook",
                    "X-Gitlab-Token": "gl-wh-secret",
                    "X-Gitlab-Event-UUID": "gl-bad-meta",
                },
            )
            assert r_gl_400.status_code == 400

            r_gl_arr = await async_client.post(
                "/api/v1/integrations/webhooks/gitlab",
                content=b"[1,2,3]",
                headers={
                    "X-Gitlab-Event": "Merge Request Hook",
                    "X-Gitlab-Token": "gl-wh-secret",
                    "X-Gitlab-Event-UUID": "gl-bad-arr",
                },
            )
            assert r_gl_arr.status_code == 400
    finally:
        app.dependency_overrides.pop(get_integration_service, None)
