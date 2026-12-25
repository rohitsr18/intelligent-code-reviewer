"""Regression tests for Round 3 Branch 38: CSV raw guard, min_severity exemptions, mixed-diff warnings, and tenant cache."""

import pytest
from httpx import AsyncClient

from app.analytics.csv_parser import parse_rules_csv
from app.reviewer.engine import ReviewDeterministicCache
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter


def test_csv_parser_blocks_bidi_on_raw_input_and_handles_nul_gracefully():
    bidi_csv = (
        "rule_id,title,language,category,severity,pattern_or_anti_pattern,guidance\n"
        "BIDI-1,Title\u202eEvil,python,security,high,bad,fix\n"
    )
    res = parse_rules_csv(bidi_csv)
    assert res.imported_count == 0
    assert res.rejected_count == 1
    assert any("TROJAN_SOURCE_BIDI" in e for e in res.errors)

    nul_res = parse_rules_csv("rule_id,title\nA\x00B,Title\n")
    assert nul_res.imported_count == 0
    assert any("NUL" in e for e in nul_res.errors)


def test_min_severity_critical_preserves_mandatory_security_and_guard_findings():
    res = ReviewAnalysisResult(
        overall_score=90,
        summary="ok",
        findings=[
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.HIGH,
                title="AI Review Blocked",
                description="blocked",
                rule_id="PROMPT-GUARD-001",
            ),
            ReviewFinding(
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.HIGH,
                title="Lockfile Warning",
                description="http://evil",
                rule_id="SUPPLY-CHAIN-001",
            ),
            ReviewFinding(
                category=FindingCategory.STYLE,
                severity=FindingSeverity.LOW,
                title="Formatting nit",
                description="minor",
            ),
        ],
    )
    filtered = NoiseFilter().filter_and_consolidate(res, min_severity="critical")
    rule_ids = {f.rule_id for f in filtered.findings}
    assert "PROMPT-GUARD-001" in rule_ids
    assert "SUPPLY-CHAIN-001" in rule_ids
    assert len(filtered.findings) == 2


def test_review_cache_invalidates_only_target_tenant():
    cache = ReviewDeterministicCache(capacity=16)
    sample = ReviewAnalysisResult(overall_score=90, summary="ok")
    k_alice = cache.compute_key("x = 1", "python", owner_id="alice")
    k_bob = cache.compute_key("x = 1", "python", owner_id="bob")
    assert k_alice != k_bob
    cache.put(k_alice, sample, owner_id="alice")
    cache.put(k_bob, sample, owner_id="bob")
    assert cache.invalidate_user("alice") == 1
    assert cache.get(k_alice) is None
    assert cache.get(k_bob) is not None


@pytest.mark.asyncio
async def test_mixed_diff_preserves_supply_chain_warning_and_pruned_redactions(
    async_client: AsyncClient,
):
    synth_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    mixed_diff = (
        "diff --git a/package-lock.json b/package-lock.json\n"
        "--- a/package-lock.json\n+++ b/package-lock.json\n"
        "@@ -1,2 +1,3 @@\n"
        f'+  "note": "{synth_aws}"\n'
        '+  "resolved": "http://evil.example/pkg.tgz"\n'
        "diff --git a/src/util.py b/src/util.py\n"
        "--- a/src/util.py\n+++ b/src/util.py\n"
        "@@ -1,1 +1,2 @@\n"
        "+def helper(x):\n+    return x + 1\n"
    )
    resp = await async_client.post(
        "/api/v1/review/submit",
        json={"code": mixed_diff, "language": "auto", "min_severity": "critical"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert synth_aws not in resp.text
    assert body["redactions_count"] >= 1
    assert any(f["rule_id"] == "SUPPLY-CHAIN-001" for f in body["analysis"]["findings"])
    assert body["analysis"]["verdict"] == "REQUEST_CHANGES"
