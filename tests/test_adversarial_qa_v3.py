"""Round 3 cross-cutting adversarial QA & CI parity tests (Branches 33-42)."""

import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

from app.analytics.models import pseudonymize_email

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_docs_and_sql_views_round3_parity():
    privacy = (REPO_ROOT / "docs" / "PRIVACY.md").read_text(encoding="utf-8")
    runbook = (REPO_ROOT / "docs" / "DEPLOYMENT_RUNBOOK.md").read_text(encoding="utf-8")
    looker = (REPO_ROOT / "docs" / "LOOKER_STUDIO_SETUP.md").read_text(encoding="utf-8")
    notices = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")

    assert "ANALYTICS_PSEUDONYM_KEY" in privacy
    assert "not irreversible anonymization" in privacy
    assert "authored_feedback" in privacy
    assert "202 Accepted" in privacy
    assert "503 Service Unavailable" in privacy
    assert "'deleted-user'" in privacy
    assert "invalidate_user" in privacy

    assert "two-phase bootstrap" in runbook
    assert "ANALYTICS_PSEUDONYM_KEY" in runbook
    assert "cloudrun-env.yaml" in runbook
    assert "gemini-4-neon" in runbook
    assert "http://" in runbook

    assert "k-anonymity" in looker
    assert "is_active ASC" in looker
    assert "httptools" in notices
    assert "PyYAML" in notices
    assert "uvloop" in notices
    assert "watchfiles" in notices

    for sql_name in (
        "vw_code_quality_trends.sql",
        "vw_developer_scorecard.sql",
        "vw_recurring_anti_patterns.sql",
    ):
        sql = (REPO_ROOT / "sql" / "views" / sql_name).read_text(encoding="utf-8")
        assert "SELECT *" not in sql, f"{sql_name} must not use SELECT *"
        assert "user_id ASC" in sql, f"{sql_name} missing deterministic user_id tie-breaker"
        # Top-level trailing ORDER BY removed (QUALIFY ORDER BY remains)
        assert not re.search(
            r"\nORDER BY\b", sql
        ), f"{sql_name} should omit top-level ORDER BY in BigQuery view"

    trends_sql = (REPO_ROOT / "sql" / "views" / "vw_code_quality_trends.sql").read_text("utf-8")
    scorecard_sql = (REPO_ROOT / "sql" / "views" / "vw_developer_scorecard.sql").read_text("utf-8")
    ap_sql = (REPO_ROOT / "sql" / "views" / "vw_recurring_anti_patterns.sql").read_text("utf-8")
    assert "COALESCE(findings_critical, 0)" in trends_sql
    assert "COALESCE(findings_critical, 0) + COALESCE(findings_high, 0)" in scorecard_sql
    assert "ORDER BY created_at DESC, is_active ASC" in ap_sql


def test_cd_embedded_env_yaml_serializer_handles_multi_item_arrays(tmp_path):
    cd_text = (REPO_ROOT / ".github" / "workflows" / "cd.yml").read_text(encoding="utf-8")
    blocks = re.findall(r"<<'PY'\n(.*?)\n\s*PY", cd_text, re.S)
    assert len(blocks) == 2
    serializer_code = textwrap.dedent(blocks[0])
    out_file = tmp_path / "cloudrun-env.yaml"

    env = {
        **os.environ,
        "ENV_FILE": str(out_file),
        "GCP_PROJECT_ID": "demo-proj",
        "REGION": "us-central1",
        "GEMINI_MODEL": "gemini-4-neon",
        "BQ_DATASET_ID": "code_reviewer_analytics",
        "IAP_AUDIENCE": "/projects/123/global/backendServices/456",
        "ANALYTICS_PSEUDONYM_KEY": "pepper-key-value-for-test",
        "ADMIN_EMAILS": '["a@example.com", "b@example.com"]',
        "REVIEWER_EMAILS": '["r1@example.com", "r2@example.com"]',
        "ALLOWED_CORS_ORIGINS": '["https://app1.example.com", "https://app2.example.com"]',
        "ALLOWED_HOSTED_DOMAINS": '["example.com"]',
        "REVIEW_RETENTION_DAYS": "90",
        "TELEMETRY_RETENTION_DAYS": "365",
    }
    res = subprocess.run(
        [sys.executable, "-c", serializer_code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Wrote 16 validated environment keys." in res.stdout
    parsed = {}
    for line in out_file.read_text(encoding="utf-8").splitlines():
        key, raw_val = line.split(": ", 1)
        parsed[key] = json.loads(raw_val)
    assert json.loads(parsed["ADMIN_EMAILS"]) == ["a@example.com", "b@example.com"]
    assert json.loads(parsed["ALLOWED_CORS_ORIGINS"]) == [
        "https://app1.example.com",
        "https://app2.example.com",
    ]
    assert parsed["GEMINI_MODEL"] == "gemini-4-neon"
    assert parsed["ANALYTICS_PSEUDONYM_KEY"] == "pepper-key-value-for-test"

    bad_env = {**env, "ADMIN_EMAILS": "not-json"}
    bad_res = subprocess.run(
        [sys.executable, "-c", serializer_code],
        env=bad_env,
        capture_output=True,
        text=True,
    )
    assert bad_res.returncode != 0
    assert "must be a valid JSON array" in bad_res.stderr


def test_pseudonymize_email_keyed_hmac_distinct_per_pepper(monkeypatch):
    monkeypatch.setattr(
        "app.analytics.models.get_settings",
        lambda: type(
            "S",
            (),
            {
                "analytics_pseudonym_key": type(
                    "K", (), {"get_secret_value": lambda self: "pepper-one"}
                )(),
                "is_production": False,
            },
        )(),
    )
    p1 = pseudonymize_email("alice@example.com")
    assert p1.startswith("pseudo-")
    assert len(p1) == len("pseudo-") + 24

    monkeypatch.setattr(
        "app.analytics.models.get_settings",
        lambda: type(
            "S",
            (),
            {
                "analytics_pseudonym_key": type(
                    "K", (), {"get_secret_value": lambda self: "pepper-two"}
                )(),
                "is_production": False,
            },
        )(),
    )
    p2 = pseudonymize_email("alice@example.com")
    assert p1 != p2


def test_ui_privacy_and_print_contract_integrated():
    html = (REPO_ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    js = (REPO_ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")
    css = (REPO_ROOT / "app" / "static" / "styles.css").read_text(encoding="utf-8")

    assert "Server-side regex and entropy redaction" in html
    assert "clearBanner = true" in js
    assert "AUTO_DETECT_MAX_CHARS = 16384" in js
    assert "MAX_CSV_UPLOAD_BYTES = 1048576" in js
    assert "pending_streaming_buffer" in js
    assert "dynamicCodeFence" in js
    assert "color: #111 !important;" in css.split("@media print", 1)[1]


def test_package_lock_per_package_spdx_license_audit():
    from app.reviewer.dependency_auditor import DependencyAuditor

    lock_json = json.dumps(
        {
            "name": "spdx-lock-test",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "spdx-lock-test", "license": "MIT"},
                "node_modules/copyleft-and": {
                    "version": "1.0.0",
                    "license": "(MIT OR BSD-3-Clause) AND GPL-3.0",
                },
                "node_modules/permit-trap": {
                    "version": "2.1.0",
                    "license": "PERMIT OR GPL-3.0",
                },
                "node_modules/permissive-or": {
                    "version": "3.0.0",
                    "license": "MIT OR Apache-2.0",
                },
                "node_modules/non-str-lic": {
                    "version": "1.2.3",
                    "license": {"type": "MIT"},
                },
            },
        }
    )
    res = DependencyAuditor().audit_dependencies(lock_json, filename="package-lock.json")
    assert res.license_violations_count == 2
    flagged = {f.package for f in res.findings if f.issue_type == "license"}
    assert flagged == {"copyleft-and", "permit-trap"}
