"""Tests for Branch 52: Evidence Gate, Quiet Mode, and Auto-Resolve tracker."""

import httpx
import pytest

from app.main import app
from app.reviewer.evidence_gate import (
    EvidenceGate,
    build_quiet_digest,
    compute_resolved_findings,
)
from app.reviewer.models import FindingCategory, FindingSeverity, ReviewFinding


def test_evidence_gate_drops_speculative_and_keeps_anchored_or_security():
    code = "def login(user):\n    return check_pw(user)\n"
    findings = [
        ReviewFinding(
            category=FindingCategory.MAINTAINABILITY,
            severity=FindingSeverity.LOW,
            title="Consider caching",
            description="Generally caching improves latency in web apps.",
        ),
        ReviewFinding(
            category=FindingCategory.BUG,
            severity=FindingSeverity.MEDIUM,
            title="Null check on line 2",
            description="Check return value.",
            line_start=2,
        ),
        ReviewFinding(
            category=FindingCategory.BUG,
            severity=FindingSeverity.MEDIUM,
            title="Check helper",
            description="Caller `check_pw` should guard empty users.",
        ),
        ReviewFinding(
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.HIGH,
            title="Unanchored High Security Alert",
            description="Critical auth risk.",
        ),
        ReviewFinding(
            category=FindingCategory.MAINTAINABILITY,
            severity=FindingSeverity.LOW,
            title="Out of range line",
            description="Hallucinated line number.",
            line_start=999,
        ),
    ]
    kept, summary = EvidenceGate().apply(findings, code=code, filename="auth.py")
    titles = [f.title for f in kept]
    assert "Consider caching" not in titles
    assert "Out of range line" not in titles
    assert "Null check on line 2" in titles
    assert "Check helper" in titles
    assert "Unanchored High Security Alert" in titles
    assert summary["suppressed_speculative_count"] == 2


def test_quiet_digest_and_auto_resolve_diff():
    nits = [
        ReviewFinding(
            category=FindingCategory.STYLE,
            severity=FindingSeverity.INFO,
            title="Blank line",
            description="Add blank line",
            line_start=3,
        )
    ]
    digest = build_quiet_digest(nits)
    assert digest is not None and digest["collapsed"] is True and digest["count"] == 1
    assert build_quiet_digest([]) is None

    prev = [
        {
            "rule_id": "SEC-PY-CMD-001",
            "category": "security",
            "severity": "critical",
            "title": "Cmd",
        },
        {"rule_id": "BUG-1", "category": "bug", "severity": "medium", "title": "Still here"},
    ]
    curr = [
        {"rule_id": "BUG-1", "category": "bug", "severity": "medium", "title": "Still here"},
        {"rule_id": "NEW-1", "category": "bug", "severity": "low", "title": "New nit"},
    ]
    res = compute_resolved_findings(prev, curr)
    assert res["resolved_count"] == 1
    assert res["persisting_count"] == 1
    assert res["new_findings_count"] == 1
    assert res["resolved_findings"][0]["rule_id"] == "SEC-PY-CMD-001"


@pytest.mark.asyncio
async def test_auto_resolve_and_evidence_gate_api_endpoints(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    eng = {"x-mock-user-id": "f52-u1", "x-mock-user-email": "f52@company.local"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    ) as c:
        r_sub = await c.post(
            "/api/v1/review/submit",
            json={
                "code": "def add(a: int, b: int) -> int:\n    return a + b\n",
                "language": "python",
                "quiet_mode": True,
                "evidence_gate": True,
                "previous_findings": [
                    {
                        "rule_id": "SEC-PY-EVAL-001",
                        "category": "security",
                        "severity": "critical",
                        "title": "eval()",
                    }
                ],
            },
            headers=eng,
        )
        assert r_sub.status_code == 201
        data = r_sub.json()
        assert data["evidence_gate_summary"]["enabled"] is True
        assert any(r["rule_id"] == "SEC-PY-EVAL-001" for r in data["resolved_findings"])

        r_ar = await c.post(
            "/api/v1/review/auto-resolve",
            json={
                "previous_findings": [{"rule_id": "OLD-1", "category": "bug", "title": "old"}],
                "current_findings": [],
            },
            headers=eng,
        )
        assert r_ar.status_code == 200 and r_ar.json()["resolved_count"] == 1
