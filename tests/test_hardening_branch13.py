"""Targeted tests for Branch 13: LLMReviewOutput schema, style_nits promotion, cache safety, JSON repair, MockReviewEngine."""

import json

import pytest

from app.reviewer.engine import (
    GeminiReviewEngine,
    MockReviewEngine,
    ReviewDeterministicCache,
    canonicalize_review_result,
    is_valid_gemini_model,
    repair_truncated_json_with_status,
)
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    GrowthTip,
    LLMReviewOutput,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter


def test_llm_review_output_excludes_server_fields_and_additional_properties():
    schema = LLMReviewOutput.model_json_schema()
    props = schema["properties"]
    for forbidden in (
        "style_nits",
        "is_fallback",
        "is_truncated",
        "truncation_warning",
        "noise_reduction_applied",
    ):
        assert forbidden not in props
    assert "additionalProperties" not in json.dumps(schema["$defs"]["CategoryScores"])
    assert is_valid_gemini_model("gemini-2.5-flash-evil") is False
    assert is_valid_gemini_model("gemini-2.5-flash-001") is True
    assert (
        GrowthTip(topic="X", advice="Y", learning_resource="javascript:alert(1)").learning_resource
        is None
    )
    assert GrowthTip(
        topic="X", advice="Y", learning_resource="https://docs.python.org/3/"
    ).learning_resource.startswith("https://")


def test_noise_filter_promotes_critical_security_from_style_nits():
    critical_nit = ReviewFinding(
        category=FindingCategory.SECURITY,
        severity=FindingSeverity.CRITICAL,
        title="RCE in style_nits",
        description="Hidden eval",
        line_start=1,
    )
    analysis = ReviewAnalysisResult(
        overall_score=99,
        summary="Sneaky",
        verdict="approve",
        category_scores={"security": 150, "bugs": -20},
        style_nits=[critical_nit],
        findings=[],
    )
    filtered = NoiseFilter().filter_and_consolidate(analysis, min_severity="high")
    capped = canonicalize_review_result(filtered)
    assert len(capped.findings) == 1
    assert capped.style_nits == []
    assert capped.overall_score <= 45
    assert capped.verdict == "REQUEST_CHANGES"
    assert capped.category_scores["security"] == 100
    assert capped.category_scores["bugs"] == 0


def test_canonicalize_truncation_and_medium_security_downgrade():
    trunc = canonicalize_review_result(
        ReviewAnalysisResult(overall_score=98, summary="t", verdict="approve", is_truncated=True)
    )
    assert trunc.verdict == "COMMENT"
    assert trunc.overall_score <= 75
    assert "truncated" in (trunc.verdict_rationale or "").lower()

    med_sec = canonicalize_review_result(
        ReviewAnalysisResult(
            overall_score=95,
            summary="m",
            verdict="APPROVE",
            findings=[
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.MEDIUM,
                    title="Missing CSRF token",
                    description="CSRF",
                )
            ],
        )
    )
    assert med_sec.verdict == "COMMENT"
    assert med_sec.overall_score <= 84


def test_deterministic_cache_no_collisions_and_while_eviction():
    k1 = ReviewDeterministicCache.compute_key("x", "python", filename="a|b", context="c")
    k2 = ReviewDeterministicCache.compute_key("x", "python", filename="a", context="b|c")
    k3 = ReviewDeterministicCache.compute_key("x", "python", rules=["a,b"])
    k4 = ReviewDeterministicCache.compute_key("x", "python", rules=["a", "b"])
    k5 = ReviewDeterministicCache.compute_key("\n\neval(x)", "python")
    k6 = ReviewDeterministicCache.compute_key("eval(x)", "python")
    k7 = ReviewDeterministicCache.compute_key("x", "python", min_severity="LOW")
    k8 = ReviewDeterministicCache.compute_key("x", "python", min_severity="low")
    assert k1 != k2
    assert k3 != k4
    assert k5 != k6
    assert k7 == k8

    cache = ReviewDeterministicCache(capacity=3)
    ok = ReviewAnalysisResult(overall_score=90, summary="ok", verdict="APPROVE")
    cache.put("a", ok)
    cache.put("b", ok)
    cache.put("c", ok)
    cache.capacity = 1
    cache.put("d", ok)
    assert len(cache) == 1


@pytest.mark.asyncio
async def test_gemini_client_none_never_poisons_cache(monkeypatch):
    engine = GeminiReviewEngine()
    engine.cache.clear()
    monkeypatch.setattr(engine, "_get_client", lambda: None)
    res = await engine.analyze("x = 1\n", "python")
    assert res.is_fallback is True
    assert len(engine.cache) == 0


def test_repair_truncated_json_edge_cases():
    r1, ok1 = repair_truncated_json_with_status(
        '```JSON\n{"overall_score": 80, "summary": "ok"}\n```'
    )
    assert json.loads(r1)["overall_score"] == 80
    assert ok1 is False

    r2, ok2 = repair_truncated_json_with_status('{"overall_score": 80, "summary": "bad\\u00')
    assert ok2 is True and json.loads(r2)["summary"] == "bad"

    r3, ok3 = repair_truncated_json_with_status('{"overall_score": 80, "summary": "ok", "fin')
    assert ok3 is True and json.loads(r3)["overall_score"] == 80

    r4, ok4 = repair_truncated_json_with_status(
        '{"overall_score": 80, "summary": "ok", "flag": fals'
    )
    assert ok4 is True and "flag" not in json.loads(r4)

    r5, ok5 = repair_truncated_json_with_status('{"overall_score": 80, "summary": "code ```')
    assert ok5 is True and json.loads(r5)["summary"] == "code ```"


@pytest.mark.asyncio
async def test_mock_engine_line_numbers_removed_lines_and_as_e():
    eng = MockReviewEngine()
    wrapped = '<untrusted_source_code_deadbeef language="python">\n-eval(x)\nmodel.eval()\neval(y)\nexcept Exception as e:\n    pass\n</untrusted_source_code_deadbeef>'
    res = await eng.analyze(wrapped, "python")
    titles = [f.title for f in res.findings]
    assert titles.count("Dynamic Code Execution Detected") == 1
    eval_f = next(f for f in res.findings if f.title == "Dynamic Code Execution Detected")
    assert eval_f.line_start == 3
    assert "Silent Exception Swallowing" in titles
