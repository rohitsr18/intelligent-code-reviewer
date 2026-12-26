"""Tests for Branch 55: Flat Pricing, BYOK, and Self-Hosted VPC Bundle."""

from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import get_settings
from app.core.pricing import build_plan_info
from app.main import app

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_plan_info_reports_zero_metering_and_never_leaks_byok_keys(monkeypatch):
    monkeypatch.setenv("DEPLOYMENT_TIER", "business")
    fake_oai = "sk-" + "test-secret-do-not-leak-9999"
    settings = get_settings().model_copy(update={"openai_api_key": SecretStr(fake_oai)})
    info = build_plan_info(settings)
    assert info["active_tier"] == "business"
    assert info["metering"]["per_re_review_fee"] == 0
    assert info["metering"]["per_file_fee"] == 0
    assert info["data_residency"]["self_hosted_vpc_ready"] is True
    assert info["byok"]["openai_configured"] is True
    assert fake_oai not in str(info)


@pytest.mark.asyncio
async def test_plan_info_endpoint(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    eng = {"x-mock-user-id": "p55-u1", "x-mock-user-email": "p55@company.local"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
    ) as c:
        r = await c.get("/api/v1/review/plan-info", headers=eng)
        assert r.status_code == 200
        assert r.json()["metering"]["predictable_flat_billing"] is True


def test_self_hosted_bundle_hardened():
    compose = (REPO_ROOT / "deploy" / "self-hosted" / "docker-compose.selfhosted.yml").read_text(
        encoding="utf-8"
    )
    env_ex = (REPO_ROOT / "deploy" / "self-hosted" / ".env.selfhosted.example").read_text(
        encoding="utf-8"
    )
    doc = (REPO_ROOT / "docs" / "SELF_HOSTED_AND_PRICING.md").read_text(encoding="utf-8")
    assert '"127.0.0.1:8080:8080"' in compose
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "IAP_AUDIENCE" in compose and "ANALYTICS_PSEUDONYM_KEY" in compose
    assert "ENABLE_MOCK_AUTH=true" not in env_ex
    assert "business" in doc and "individual" in doc
