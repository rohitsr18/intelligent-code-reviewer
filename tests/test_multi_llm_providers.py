"""Tests for multi-provider flagship LLM registry, selection API, OpenAI GPT, and Anthropic Claude."""

import json

import httpx
import pytest
from httpx import AsyncClient
from pydantic import SecretStr

from app.core.config import Settings, get_settings
from app.reviewer.engine import GeminiReviewEngine
from app.reviewer.model_registry import (
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_OPENAI_MODEL,
    build_public_model_catalog,
    check_model_availability,
    get_model_spec,
)
from app.reviewer.providers import (
    ANTHROPIC_MESSAGES_URL,
    OPENAI_RESPONSES_URL,
    ProviderHTTPStatusError,
    extract_anthropic_response_text,
    extract_openai_response_text,
    invoke_anthropic_review,
    invoke_openai_review,
)

_SYNTH_OAI = "sk-" + "test-openai-" + "1234567890"
_SYNTH_ANT = "sk-" + "ant-test-" + "1234567890"

_VALID_LLM_JSON = json.dumps(
    {
        "overall_score": 88,
        "summary": "Clean implementation with minor edge-case suggestion.",
        "verdict": "COMMENT",
        "category_scores": {"bugs": 90, "security": 92, "architecture": 85},
        "findings": [],
        "growth_tips": [],
        "quick_wins": [],
        "key_risks": [],
    }
)


def test_model_registry_flagships_and_secret_free_catalog():
    assert DEFAULT_GEMINI_MODEL == "gemini-4-neon"
    assert DEFAULT_OPENAI_MODEL == "gpt-6.3-astra"
    assert DEFAULT_ANTHROPIC_MODEL == "claude-opus-5-6"

    cfg = Settings(
        ENVIRONMENT="test",
        OPENAI_API_KEY=SecretStr(_SYNTH_OAI),
        ANTHROPIC_API_KEY=SecretStr(_SYNTH_ANT),
    )
    catalog = build_public_model_catalog(cfg)
    raw = json.dumps(catalog)
    assert _SYNTH_OAI not in raw
    assert _SYNTH_ANT not in raw
    assert catalog["default_model"] == "gemini-4-neon"
    assert catalog["providers"] == {"gemini": True, "openai": True, "anthropic": True}

    ids = {m["id"] for m in catalog["models"]}
    assert {
        "gemini-4-neon",
        "gemini-4-carbon",
        "gpt-6.3-astra",
        "gpt-6.2-sol",
        "claude-opus-5-6",
        "claude-fable-5-2",
        "claude-sonnet-5-6",
    }.issubset(ids)

    # Production mode blocks third-party providers unless explicitly opted in
    prod_cfg = Settings(
        ENVIRONMENT="production",
        OPENAI_API_KEY=SecretStr(_SYNTH_OAI),
        ANTHROPIC_API_KEY=SecretStr(_SYNTH_ANT),
        ALLOW_OPENAI_IN_PROD=False,
        ALLOW_ANTHROPIC_IN_PROD=False,
    )
    oai_spec = get_model_spec("gpt-6.3-astra")
    ant_spec = get_model_spec("claude-opus-5-6")
    assert oai_spec is not None and ant_spec is not None
    assert check_model_availability(oai_spec, prod_cfg)[0] is False
    assert check_model_availability(ant_spec, prod_cfg)[0] is False
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        prod_cfg.validate_production_security()


def test_openai_and_anthropic_response_extractors():
    assert extract_openai_response_text({"output_text": '{"a": 1}'}) == '{"a": 1}'
    nested = {
        "output": [
            {"type": "reasoning", "summary": []},
            {
                "type": "message",
                "content": [{"type": "output_text", "text": '{"b": 2}'}],
            },
        ]
    }
    assert extract_openai_response_text(nested) == '{"b": 2}'

    ant = {
        "content": [
            {"type": "thinking", "thinking": "internal chain"},
            {"type": "text", "text": '{"c": 3}'},
        ]
    }
    assert extract_anthropic_response_text(ant) == '{"c": 3}'


@pytest.mark.asyncio
async def test_invoke_openai_and_anthropic_clients_with_mock_transport():
    captured_oai = {}

    def oai_handler(request: httpx.Request) -> httpx.Response:
        captured_oai["url"] = str(request.url)
        captured_oai["auth"] = request.headers.get("authorization")
        captured_oai["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"output_text": _VALID_LLM_JSON})

    oai_txt = await invoke_openai_review(
        api_key=_SYNTH_OAI,
        model="gpt-6.3-astra",
        system_instruction="Review code.",
        prompt="def x(): return 1",
        reasoning_effort="high",
        transport=httpx.MockTransport(oai_handler),
    )
    assert oai_txt == _VALID_LLM_JSON
    assert captured_oai["url"] == OPENAI_RESPONSES_URL
    assert captured_oai["auth"] == f"Bearer {_SYNTH_OAI}"
    assert captured_oai["body"]["reasoning"] == {"effort": "high"}
    assert "temperature" not in captured_oai["body"]

    def oai_500(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="sensitive internal detail")

    with pytest.raises(ProviderHTTPStatusError, match="openai API returned HTTP 500"):
        await invoke_openai_review(
            api_key=_SYNTH_OAI,
            model="gpt-6.3-astra",
            system_instruction="s",
            prompt="p",
            transport=httpx.MockTransport(oai_500),
        )

    ant_calls = []

    def ant_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        ant_calls.append((str(request.url), request.headers.get("x-api-key"), body))
        if "thinking" in body:
            return httpx.Response(400, json={"error": "thinking unsupported on tier"})
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": _VALID_LLM_JSON}]},
        )

    ant_txt = await invoke_anthropic_review(
        api_key=_SYNTH_ANT,
        model="claude-opus-5-6",
        system_instruction="Review code.",
        prompt="def x(): return 1",
        use_adaptive_thinking=True,
        transport=httpx.MockTransport(ant_handler),
    )
    assert ant_txt == _VALID_LLM_JSON
    assert len(ant_calls) == 2
    assert ant_calls[0][0] == ANTHROPIC_MESSAGES_URL
    assert ant_calls[0][1] == _SYNTH_ANT
    assert ant_calls[0][2]["thinking"] == {"type": "adaptive"}
    assert "thinking" not in ant_calls[1][2]


@pytest.mark.asyncio
async def test_engine_routes_external_providers_and_fails_closed_without_keys():
    engine = GeminiReviewEngine()
    engine.settings = Settings(ENVIRONMENT="test")

    # Must NEVER silently send code to Gemini when user explicitly asked for GPT without key
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        await engine.analyze(
            code="def f(): return 1",
            language="python",
            model="gpt-6.3-astra",
        )

    # With keys + MockTransport, GPT & Claude execute and return model-attributed results
    engine.settings = Settings(
        ENVIRONMENT="test",
        OPENAI_API_KEY=SecretStr(_SYNTH_OAI),
        ANTHROPIC_API_KEY=SecretStr(_SYNTH_ANT),
    )
    engine._http_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json=(
                {"output_text": _VALID_LLM_JSON}
                if "openai.com" in str(req.url)
                else {"content": [{"type": "text", "text": _VALID_LLM_JSON}]}
            ),
        )
    )

    oai_res = await engine.analyze(
        code="def route_oai(): return 1",
        language="python",
        model="gpt-6.3-astra",
    )
    ant_res = await engine.analyze(
        code="def route_ant(): return 2",
        language="python",
        model="claude-opus-5-6",
    )
    assert oai_res.model_used == "gpt-6.3-astra"
    assert oai_res.is_fallback is False
    assert ant_res.model_used == "claude-opus-5-6"
    assert ant_res.is_fallback is False


@pytest.mark.asyncio
async def test_models_endpoint_validation_and_submit_flow(async_client: AsyncClient, monkeypatch):
    # 1. Catalog endpoint works & exposes no secrets
    cat = await async_client.get("/api/v1/review/models")
    assert cat.status_code == 200
    body = cat.json()
    assert body["default_model"] == "gemini-4-neon"
    assert body["recommended_by_provider"]["openai"] == "gpt-6.3-astra"
    assert body["recommended_by_provider"]["anthropic"] == "claude-opus-5-6"

    # 2. Arbitrary/unknown model IDs rejected with HTTP 422
    bad = await async_client.post(
        "/api/v1/review/submit",
        json={"code": "x = 1", "language": "python", "model": "evil-model-999"},
    )
    assert bad.status_code == 422

    # 3. Valid Gemini model selection succeeds and propagates model_used
    ok_gem = await async_client.post(
        "/api/v1/review/submit",
        json={
            "code": "def add(a, b): return a + b",
            "language": "python",
            "model": "gemini-4-neon",
        },
    )
    assert ok_gem.status_code == 201
    assert ok_gem.json()["analysis"]["model_used"] == "gemini-4-neon"

    # 4. Selecting GPT without OPENAI_API_KEY fails closed with HTTP 503
    settings = get_settings()
    monkeypatch.setattr(settings, "openai_api_key", None)
    missing_oai = await async_client.post(
        "/api/v1/review/submit",
        json={
            "code": "def add(a, b): return a + b",
            "language": "python",
            "model": "gpt-6.3-astra",
        },
    )
    assert missing_oai.status_code == 503
    assert "OPENAI_API_KEY" in missing_oai.json()["detail"]

    # 5. Once key is configured, selecting GPT or Claude works end-to-end
    monkeypatch.setattr(settings, "openai_api_key", SecretStr(_SYNTH_OAI))
    ok_oai = await async_client.post(
        "/api/v1/review/submit",
        json={
            "code": "def add(a, b): return a + b",
            "language": "python",
            "model": "gpt-6.3-astra",
        },
    )
    assert ok_oai.status_code == 201
    assert ok_oai.json()["analysis"]["model_used"] == "gpt-6.3-astra"
    assert _SYNTH_OAI not in ok_oai.text

    # 6. Multi-file diff submission forwards selected model cleanly
    diff = (
        "diff --git a/src/util.py b/src/util.py\n"
        "--- a/src/util.py\n"
        "+++ b/src/util.py\n"
        "@@ -1,1 +1,4 @@\n"
        "+def calc(x):\n+    return x + 1\n+    # a\n+    # b\n"
    )
    ok_diff = await async_client.post(
        "/api/v1/review/submit",
        json={"code": diff, "language": "auto", "model": "gemini-4-carbon"},
    )
    assert ok_diff.status_code == 201

    # 7. Session revision enforces model allowlist (422) and fail-closed provider check (503)
    sess = await async_client.post(
        "/api/v1/sessions",
        json={"title": "Model selector session", "language": "python"},
    )
    assert sess.status_code == 201
    sid = sess.json()["session_id"]

    bad_rev = await async_client.post(
        f"/api/v1/sessions/{sid}/revise",
        json={"code": "def f(): return 1", "model": "not-a-real-model"},
    )
    assert bad_rev.status_code == 422

    monkeypatch.setattr(settings, "anthropic_api_key", None)
    missing_ant = await async_client.post(
        f"/api/v1/sessions/{sid}/revise",
        json={"code": "def f(): return 1", "model": "claude-opus-5-6"},
    )
    assert missing_ant.status_code == 503

    monkeypatch.setattr(settings, "anthropic_api_key", SecretStr(_SYNTH_ANT))
    ok_rev = await async_client.post(
        f"/api/v1/sessions/{sid}/revise",
        json={"code": "def f(): return 1", "model": "claude-opus-5-6"},
    )
    assert ok_rev.status_code == 200
    assert _SYNTH_ANT not in ok_rev.text
