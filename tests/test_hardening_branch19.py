import json
import os
import subprocess
import sys
from unittest.mock import patch

from scripts.pr_review_bot import (
    _safe_code_fence,
    analyze_diff_locally,
    analyze_diff_remotely,
    format_markdown_pr_comment,
    post_github_pr_comment,
)

# Dynamically construct synthetic secret to avoid push-protection triggers
_GH_SECRET = "ghp_" + "9876543210fedcba9876543210fedcba9876"


def test_pr_review_bot_cli_direct_and_module_execution():
    direct = subprocess.run(
        [sys.executable, "scripts/pr_review_bot.py", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert direct.returncode == 0, direct.stderr

    mod = subprocess.run(
        [sys.executable, "-m", "scripts.pr_review_bot", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert mod.returncode == 0, mod.stderr


def test_analyze_diff_locally_allows_secret_removal_and_flags_added_secret():
    removal_diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        f'-api_key = "{_GH_SECRET}"\n'
        '+api_key = os.environ["API_KEY"]\n'
    )
    clean_res = analyze_diff_locally(removal_diff, "python")
    assert clean_res["redactions_count"] == 0
    assert clean_res["analysis"]["findings"] == []

    add_diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,1 +1,2 @@\n"
        f'+api_key = "{_GH_SECRET}"\n'
    )
    bad_res = analyze_diff_locally(add_diff, "python")
    assert bad_res["redactions_count"] == 1
    assert bad_res["analysis"]["findings"][0]["severity"] == "critical"
    assert bad_res["analysis"]["findings"][0]["line_start"] == 5


def test_pr_review_bot_blocks_plaintext_http_and_untrusted_comments_url(tmp_path):
    with patch("httpx.Client.post") as mock_post:
        res = analyze_diff_remotely(
            "http://reviewer.example.com",
            "+x = 1\n",
            "python",
            "org/repo",
            auth_token="secret-token",
        )
        assert res is None
        mock_post.assert_not_called()

    event_file = tmp_path / "evil_event.json"
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "comments_url": "https://evil.example.com/repos/a/b/issues/1/comments"
                }
            }
        ),
        encoding="utf-8",
    )
    with patch.dict(os.environ, {"GITHUB_TOKEN": "tok", "GITHUB_EVENT_PATH": str(event_file)}):
        with patch("httpx.Client.post") as mock_post:
            assert post_github_pr_comment("test") is False
            mock_post.assert_not_called()


def test_format_markdown_edge_cases_fence_truncation_null_pruning():
    fence = _safe_code_fence("````\nevil\n````")
    assert fence.startswith("`````suggestion\n")

    md = format_markdown_pr_comment(
        {
            "redactions_count": None,
            "pruning_summary": None,
            "analysis": {
                "overall_score": True,
                "summary": "A" * 70_000,
                "findings": [
                    {
                        "severity": "medium",
                        "title": "Edge",
                        "description": "ok",
                        "line_start": True,
                    }
                ],
                "growth_tips": [
                    {
                        "topic": "Link",
                        "advice": "safe",
                        "learning_resource": "https://example.com/a(b)c",
                    }
                ],
            },
        }
    )
    assert len(md) <= 65_536
    assert "Report truncated" in md
    assert "Approved / High Quality" not in md

    warn_md = format_markdown_pr_comment(
        {
            "pruning_summary": {
                "pruned_files_count": 1,
                "reduction_percentage": 50.0,
                "tokens_saved_estimate": 1000,
                "supply_chain_warnings": ["Insecure http://registry.evil/pkg.tgz"],
            },
            "analysis": {"overall_score": 90, "summary": "ok", "findings": []},
        }
    )
    assert "Supply-Chain Warnings" in warn_md
    assert "Advisory: High Quality" in warn_md


def test_infra_dockerfile_requirements_and_workflows_hardened():
    with open("terraform/main.tf", encoding="utf-8") as f:
        tf_main = f.read()
    assert "compute.googleapis.com" in tf_main

    with open("terraform/firestore.tf", encoding="utf-8") as f:
        tf_fs = f.read()
    assert "google_firestore_index" in tf_fs
    assert "google_firestore_field" in tf_fs
    assert "ttl_config" in tf_fs
    assert "POINT_IN_TIME_RECOVERY_ENABLED" in tf_fs

    with open("terraform/load_balancer.tf", encoding="utf-8") as f:
        tf_lb = f.read()
    assert "var.provision_load_balancer" in tf_lb
    assert "google_compute_security_policy" in tf_lb
    assert "google_compute_managed_ssl_certificate" in tf_lb

    with open("terraform/variables.tf", encoding="utf-8") as f:
        tf_vars = f.read()
    assert "default     = []" in tf_vars
    assert "^[a-zA-Z0-9_]{1,1024}$" in tf_vars

    with open("terraform/cloud_run.tf", encoding="utf-8") as f:
        tf_run = f.read()
    assert "ignore_changes" in tf_run
    assert "max_instance_request_concurrency" in tf_run

    with open(".github/workflows/ci.yml", encoding="utf-8") as f:
        ci = f.read()
    assert "|| echo" not in ci
    assert "persist-credentials: false" in ci
    assert "--cov-fail-under=90" in ci
    assert "node --check app/static/app.js" in ci

    with open(".github/workflows/cd.yml", encoding="utf-8") as f:
        cd = f.read()
    assert "workflow_run.head_sha" in cd
    assert "workflow_run.event == 'push'" in cd
    assert "--service-account=sa-code-reviewer@" in cd
    assert "RepoDigests" in cd
    assert "admin@company\\.com" in cd

    with open(".github/workflows/pr_reviewer.yml", encoding="utf-8") as f:
        prv = f.read()
    assert "PYTHONPATH=. python -m scripts.pr_review_bot" in prv
    assert "persist-credentials: false" in prv

    with open("Dockerfile", encoding="utf-8") as f:
        df = f.read()
    assert "THIRD_PARTY_NOTICES.md" in df
    assert "--no-server-header" in df
    assert "--chown=root:root" in df

    with open("requirements.txt", encoding="utf-8") as f:
        reqs = f.read()
    assert "google-cloud-aiplatform" not in reqs

    with open(".dockerignore", encoding="utf-8") as f:
        di = f.read()
    assert "!THIRD_PARTY_NOTICES.md" in di
    assert "*.tfstate" in di
