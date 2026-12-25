"""UAT & Canary (Staged Rollout) Tests — User acceptance criteria and canary gate logic."""

import httpx
import pytest
from httpx import AsyncClient

from scripts.canary_verify import run_canary_checks


@pytest.mark.uat
def test_canary_gate_passes_healthy_and_blocks_degraded_or_missing_headers():
    def healthy_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"status": "ready", "version": "1.0.0"},
            headers={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
            },
        )

    ok, errs = run_canary_checks(
        "https://canary.code-sarathi.example",
        probes=5,
        transport=httpx.MockTransport(healthy_handler),
    )
    assert ok is True
    assert errs == []

    # Missing CSP header must fail canary promotion
    def missing_csp_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"status": "ready"},
            headers={"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"},
        )

    ok_hdr, errs_hdr = run_canary_checks(
        "https://canary.code-sarathi.example",
        probes=3,
        transport=httpx.MockTransport(missing_csp_handler),
    )
    assert ok_hdr is False
    assert any("content-security-policy" in e for e in errs_hdr)

    # HTTP 500 error triggers rollback decision
    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"status": "error"})

    ok_500, errs_500 = run_canary_checks(
        "https://canary.code-sarathi.example",
        probes=3,
        transport=httpx.MockTransport(failing_handler),
    )
    assert ok_500 is False
    assert any("Error rate" in e for e in errs_500)

    # Plaintext HTTP remote URL refused
    with pytest.raises(ValueError, match="https://"):
        run_canary_checks(
            "http://canary.code-sarathi.example", transport=httpx.MockTransport(healthy_handler)
        )


@pytest.mark.uat
@pytest.mark.asyncio
async def test_uat_acceptance_scenarios_clean_vs_vulnerable_code(async_client: AsyncClient):
    """Verifies core beta-to-GA user stories from a developer's perspective."""
    # Story 1: Developer submits clean Python utility -> receives high score & non-blocking verdict
    clean = await async_client.post(
        "/api/v1/review/submit",
        json={
            "code": (
                "def clamp(value: float, low: float, high: float) -> float:\n"
                '    """Clamps a numeric value inside [low, high]."""\n'
                "    if low > high:\n"
                '        raise ValueError("low must be <= high")\n'
                "    return max(low, min(high, value))\n"
            ),
            "language": "python",
            "filename": "math_utils.py",
        },
    )
    assert clean.status_code == 201
    assert clean.json()["analysis"]["overall_score"] >= 80
    assert clean.json()["analysis"]["verdict"] != "REQUEST_CHANGES"

    # Story 2: Developer submits vulnerable SQLi + pickle -> receives blocking verdict & CWE findings
    vuln = await async_client.post(
        "/api/v1/review/submit",
        json={
            "code": (
                "import pickle\n"
                "def fetch(cursor, uid, blob):\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
                "    return pickle.loads(blob)\n"
            ),
            "language": "python",
            "filename": "repo.py",
        },
    )
    assert vuln.status_code == 201
    assert vuln.json()["analysis"]["verdict"] == "REQUEST_CHANGES"
    assert vuln.json()["analysis"]["overall_score"] <= 45

    # Story 3: Developer exports personal data as valid structured JSON (GDPR Art. 20)
    exp = await async_client.get("/api/v1/privacy/export")
    assert exp.status_code == 200
    assert "reviews" in exp.json()
    assert "telemetry_events" in exp.json()
