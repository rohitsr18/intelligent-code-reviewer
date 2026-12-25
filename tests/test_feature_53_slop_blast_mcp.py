"""Tests for Branch 53: AI Slop Detection, Blast-Radius Scoring, and MCP Security Scanner."""

import httpx
import pytest

from app.main import app
from app.reviewer.blast_radius import BlastRadiusScorer
from app.reviewer.mcp_scanner import MCPAgentSecurityScanner
from app.reviewer.slop_detector import AISlopDetector


def test_ai_slop_detector_flags_dead_code_wrapper_dup_hallucination_and_untested_branch():
    code = (
        "import requests\n"
        "def _unused_helper():\n"
        "    return 1\n"
        "    x = 2\n"
        "def thin_wrap(a, b):\n"
        "    return real_fn(a, b)\n"
        "class OneMethod:\n"
        "    def run(self):\n"
        "        return 1\n"
        "def fetch():\n"
        "    return requests.get_json('https://example.com')\n"
        "def branchy(val):\n"
        "    if val > 0:\n"
        "        raise ValueError('bad')\n"
        "    return val\n"
        "def test_other():\n"
        "    assert True\n"
        "def dup_a(x):\n"
        "    step_alpha = x + 100\n"
        "    step_beta = step_alpha * 2\n"
        "    step_gamma = step_beta - 5\n"
        "    step_delta = step_gamma + 1\n"
        "    return step_delta + step_alpha\n"
        "def dup_b(x):\n"
        "    step_alpha = x + 100\n"
        "    step_beta = step_alpha * 2\n"
        "    step_gamma = step_beta - 5\n"
        "    step_delta = step_gamma + 1\n"
        "    return step_delta + step_alpha\n"
    )
    res = AISlopDetector().detect(code, filename="service.py", language="python")
    assert res.dead_code_count >= 2
    assert res.abstraction_count >= 2
    assert res.hallucination_count >= 1
    assert res.missing_branch_tests_count >= 1
    assert res.duplication_count >= 1
    assert res.slop_score < 60


def test_blast_radius_scorer_routes_docs_low_and_auth_hotspot_high():
    low = BlastRadiusScorer().score(
        "diff --git a/docs/guide.md b/docs/guide.md\n--- a/docs/guide.md\n+++ b/docs/guide.md\n@@ -1 +1 @@\n+hi\n"
    )
    assert low.risk_level == "LOW"
    assert low.routing_recommendation == "fast_track"

    high = BlastRadiusScorer().score(
        "diff --git a/app/auth/iap.py b/app/auth/iap.py\n--- a/app/auth/iap.py\n+++ b/app/auth/iap.py\n@@ -1 +1 @@\n+from app.core.config import get_settings\n"
        "diff --git a/app/payments/billing.py b/app/payments/billing.py\n--- a/app/payments/billing.py\n+++ b/app/payments/billing.py\n@@ -1 +1 @@\n+from app.core.config import get_settings\n",
        churn_counts={"app/auth/iap.py": 72},
    )
    assert high.risk_level == "HIGH"
    assert high.routing_recommendation == "senior_security_review"
    assert "senior-security" in high.recommended_reviewers
    assert "payments-owner" in high.recommended_reviewers
    assert "app/auth/iap.py" in high.hotspot_files
    assert "app.core.config" in high.high_fan_in_symbols


def test_mcp_scanner_catches_wildcard_scope_auth_bypass_inj_and_hitl():
    fake_tok = "ghp_" + "1234567890abcdef" * 2 + "1234"
    code = (
        'allowed_tools = ["*"]\n'
        "allow_all_tools = True\n"
        "IAP_ENABLED = false\n"
        'system_prompt = f"Use {tool_output}"\n'
        f'token = "{fake_tok}"\n'
        "def delete_account(account_id):\n"
        "    return account_id\n"
    )
    res = MCPAgentSecurityScanner().scan(code, filename="mcp_server.py")
    assert res.is_safe is False
    assert res.critical_count >= 2
    rule_ids = {f.rule_id for f in res.findings}
    assert {
        "MCP-SCOPE-001",
        "MCP-SCOPE-002",
        "MCP-AUTH-001",
        "MCP-INJ-001",
        "MCP-HITL-001",
    }.issubset(rule_ids)
    assert fake_tok not in res.model_dump_json()


@pytest.mark.asyncio
async def test_branch_53_endpoints_and_submit_integration(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    eng = {"x-mock-user-id": "f53-u1", "x-mock-user-email": "f53@company.local"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    ) as c:
        r_slop = await c.post(
            "/api/v1/review/detect-slop",
            json={"code": "requests.get_json('https://x')\n", "language": "python"},
            headers=eng,
        )
        assert r_slop.status_code == 200 and r_slop.json()["hallucination_count"] == 1

        r_br = await c.post(
            "/api/v1/review/blast-radius",
            json={
                "code": "+x = 1",
                "filename": "app/auth/iap.py",
                "churn_counts": {"app/auth/iap.py": 60},
            },
            headers=eng,
        )
        assert r_br.status_code == 200 and r_br.json()["risk_level"] == "HIGH"

        r_mcp = await c.post(
            "/api/v1/review/scan-mcp",
            json={"code": 'allowed_tools = ["*"]\nIAP_ENABLED=false\n'},
            headers=eng,
        )
        assert r_mcp.status_code == 200 and r_mcp.json()["critical_count"] >= 2

        r_sub = await c.post(
            "/api/v1/review/submit",
            json={
                "code": 'allowed_tools = ["*"]\n',
                "language": "python",
                "filename": "app/auth/mcp.py",
            },
            headers=eng,
        )
        assert r_sub.status_code == 201
        body = r_sub.json()
        assert body["mcp_security_summary"]["critical_count"] >= 1
        assert body["blast_radius_summary"]["risk_level"] in ("MEDIUM", "HIGH")
        assert body["slop_summary"] is not None
