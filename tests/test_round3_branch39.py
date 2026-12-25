"""Round 3 Branch 39 regression tests: Terraform, CI/CD, Docker, and PR bot hardening."""

from pathlib import Path

from scripts.pr_review_bot import (
    _safe_code_fence,
    _safe_md_link_url,
    analyze_diff_locally,
    format_markdown_pr_comment,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cd_workflow_hardening_and_env_yaml_serialization():
    cd = (REPO_ROOT / ".github" / "workflows" / "cd.yml").read_text(encoding="utf-8")
    assert "concurrency:" in cd
    assert "head_repository.full_name == github.repository" in cd
    assert "ANALYTICS_PSEUDONYM_KEY" in cd
    assert "env_vars_file:" in cd
    assert "env_vars: |" not in cd
    assert "gemini-4-neon" in cd
    assert "^[0-9a-f]{40}$" in cd
    assert "@sha256:[0-9a-f]{64}$" in cd
    assert cd.count("gcloud run services describe") == 1
    assert "--format=json" in cd
    assert 'if [ "${{ github.event_name }}"' not in cd


def test_terraform_iap_and_cloud_run_hardening():
    main_tf = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
    cloud_run_tf = (REPO_ROOT / "terraform" / "cloud_run.tf").read_text(encoding="utf-8")
    lb_tf = (REPO_ROOT / "terraform" / "load_balancer.tf").read_text(encoding="utf-8")
    iam_tf = (REPO_ROOT / "terraform" / "iam.tf").read_text(encoding="utf-8")
    vars_tf = (REPO_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")

    assert "google-beta" in main_tf
    assert 'default     = "gemini-4-neon"' in vars_tf
    assert 'contains(["development", "test", "testing"]' in cloud_run_tf
    assert "Two-phase bootstrap" in cloud_run_tf
    assert "var.provision_load_balancer || !var.iap_enabled" in cloud_run_tf
    assert "enabled              = true" in lb_tf
    assert "depends_on = [google_project_service.enabled_apis]" in lb_tf
    assert "google_compute_global_forwarding_rule" in lb_tf
    assert "https_redirect         = true" in lb_tf
    assert "google_project_service_identity" in iam_tf
    assert "iap.googleapis.com" in iam_tf
    assert "lb_iap_service_account_email must be set" in iam_tf


def test_dockerfile_and_ignore_files_hardening():
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")

    assert "http://127.0.0.1:{port}/health/live" in dockerfile
    assert '\\"${PORT:-8080}\\"' in dockerfile
    assert '\\"${FORWARDED_ALLOW_IPS:-127.0.0.1}\\"' in dockerfile

    expected_patterns = [
        "*.credentials.json",
        "*.p12",
        "*.pfx",
        "*.jks",
        ".npmrc",
        ".pypirc",
        "*.sqlite*",
        "*.db",
        "*.log",
        "*.bak",
        "application_default_credentials.json",
        "*.crt",
        "*.der",
        "*-key.json",
    ]
    for pattern in expected_patterns:
        assert pattern in dockerignore, f"Missing from .dockerignore: {pattern}"
        assert pattern in gitignore, f"Missing from .gitignore: {pattern}"


def test_pr_review_bot_hunk_line_numbers_and_exec_precision():
    fake_token = "ghp_" + "1234567890abcdef" * 2 + "1234"
    diff = (
        "diff --git a/app/service.py b/app/service.py\n"
        "--- a/app/service.py\n"
        "+++ b/app/service.py\n"
        "@@ -40,4 +50,8 @@\n"
        " def handler(data, pattern):\n"
        "+    retrieval(data)\n"
        "+    interval(10)\n"
        "+    match = pattern.exec(data)\n"
        "+    # avoid eval(user_input)\n"
        f'+    tok = "{fake_token}"\n'
        "+    return eval(data)\n"
    )
    res = analyze_diff_locally(diff, "python")
    findings = res["analysis"]["findings"]
    titles = [f["title"] for f in findings]

    # Only the real token (line 55) and real eval(data) (line 56) should trigger
    assert sum(1 for t in titles if "Arbitrary Code Execution Risk" in t) == 1
    exec_finding = next(f for f in findings if "Arbitrary Code Execution Risk" in f["title"])
    token_finding = next(f for f in findings if "GITHUB_TOKEN" in f["title"])
    assert token_finding["line_start"] == 55
    assert exec_finding["line_start"] == 56


def test_pr_review_bot_https_links_text_fence_and_single_line_headings():
    assert _safe_md_link_url("http://insecure.example.com/guide") is None
    assert _safe_md_link_url("https://cloud.google.com/docs") == "https://cloud.google.com/docs"
    assert _safe_code_fence("x = 1").startswith("```text\n")

    comment = format_markdown_pr_comment(
        {
            "review_id": "r1",
            "redactions_count": 0,
            "analysis": {
                "overall_score": 80,
                "summary": "ok",
                "findings": [
                    {
                        "severity": "medium",
                        "title": "Line1\n### InjectedHeading",
                        "description": "desc",
                        "suggested_fix": "safe_val()",
                        "line_start": 10,
                    }
                ],
                "growth_tips": [
                    {
                        "topic": "Tip\nBreak",
                        "advice": "Stay safe\r\nnow",
                        "learning_resource": "http://bad.example.com",
                    }
                ],
            },
        }
    )
    assert "```suggestion" not in comment
    assert "```text\nsafe_val()\n```" in comment
    assert "Line1 ### InjectedHeading" in comment
    assert "\n### InjectedHeading" not in comment
    assert "http://bad.example.com" not in comment


def test_install_git_hooks_prefers_venv_and_reads_stdin():
    script = (REPO_ROOT / "scripts" / "install_git_hooks.sh").read_text(encoding="utf-8")
    assert "${REPO_ROOT}/.venv/bin/python" in script
    assert "while read -r _local_ref local_sha _remote_ref remote_sha" in script
    assert "ZERO_SHA" in script
