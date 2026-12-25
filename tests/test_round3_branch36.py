"""Regression tests for Round 3 Branch 36: diff_utils, pruner, batch_engine, noise_filter, and engine."""

import asyncio
import time

from app.reviewer.batch_engine import BatchReviewEngine
from app.reviewer.diff_pruner import DiffPruner
from app.reviewer.diff_utils import (
    is_unified_diff,
    parse_diff_git_header,
    split_unified_diff,
    unquote_git_path,
)
from app.reviewer.engine import canonicalize_review_result, repair_truncated_json_with_status
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter


def test_diff_utils_octal_redos_spoofing_symlink_and_mixed_header():
    # Out-of-range octal must not raise ValueError
    out = unquote_git_path('"a/\\400.py"')
    assert "\\400" in out

    # Mixed unquoted + quoted header
    assert parse_diff_git_header('diff --git a/plain.py "b/sp ace.py"') == (
        "plain.py",
        "sp ace.py",
    )

    # ReDoS budget on is_unified_diff
    evil = '--- "' + ('"' * 8_000) + "\n+++ b/x.py\n"
    t0 = time.perf_counter()
    is_unified_diff(evil)
    assert (time.perf_counter() - t0) < 0.2

    # Post-hunk header injection ignored & existing symlink mode 120000 detected
    diff = (
        "diff --git a/src/auth.py b/src/auth.py\n"
        "old mode 120000\n"
        "new mode 100644\n"
        "@@ -1,1 +1,2 @@\n"
        "+GIT binary patch\n"
        "+++ /dev/null\n"
    )
    parsed = split_unified_diff(diff)
    assert len(parsed) == 1
    assert parsed[0].is_symlink is True
    assert parsed[0].is_binary is False
    assert parsed[0].is_deleted is False
    assert parsed[0].display_path == "src/auth.py"


def test_diff_pruner_traversal_and_lockfile_supply_chain_bypasses():
    pruner = DiffPruner()
    assert pruner.should_prune_file("dist/../src/auth.py")[0] is False
    assert pruner.should_prune_file(".github/workflows/build/deploy.yml")[0] is False

    lock_diff = (
        "diff --git a/package-lock.json b/package-lock.json\n"
        "--- a/package-lock.json\n"
        "+++ b/package-lock.json\n"
        "@@ -1,3 +1,4 @@\n"
        '-  "integrity": "sha512-abcdef"\n'
        '+  "integrity": "sha1-123456"\n'
        '+  "resolved": "http:\\/\\/evil.example\\/pkg.tgz"\n'
        '+  "tarball": "file:///tmp/evil.tgz"\n'
    )
    res = pruner.prune_diff(lock_diff)
    assert len(res.supply_chain_warnings) >= 2
    assert any("downgraded" in w for w in res.supply_chain_warnings)


def test_batch_engine_fast_path_deletions_and_priority_capping():
    be = BatchReviewEngine(max_files_per_diff=2)
    # Deletion in YAML must NOT be fast-pathed
    assert be.classify_file_unit("config.yaml", "@@ -1 +0,0 @@\n-auth_required: true\n")[0] is False
    # Symlink README must NOT be fast-pathed
    assert be.classify_file_unit("README.md", "@@ -1 +1 @@\n+hi\n", is_symlink=True)[0] is False

    diff = (
        "diff --git a/docs/a.md b/docs/a.md\n@@ -1 +1 @@\n+# A\n"
        "diff --git a/docs/b.md b/docs/b.md\n@@ -1 +1 @@\n+# B\n"
        "diff --git a/src/auth.py b/src/auth.py\n@@ -1 +1 @@\n+x = eval(y)\n"
    )
    res = asyncio.run(be.analyze_diff_parallel(diff, skip_pruning=True))
    assert any("SYS-BATCH-LIMIT-001" == f.rule_id for f in res.findings)
    assert any(
        "auth" in f.title.lower() or "eval" in f.description.lower() or "eval" in f.title.lower()
        for f in res.findings
    )


def test_engine_json_repair_redos_fallback_cap_and_noise_filter():
    malformed = '{"a":"' + ("x" * 16_000) + '":"'
    t0 = time.perf_counter()
    repair_truncated_json_with_status(malformed)
    assert (time.perf_counter() - t0) < 0.5

    fb = canonicalize_review_result(
        ReviewAnalysisResult(overall_score=95, summary="ok", verdict="APPROVE", is_fallback=True)
    )
    assert fb.overall_score <= 75
    assert fb.verdict == "COMMENT"

    # Distinct supply-chain warnings on same line must NOT collapse
    multi_sc = canonicalize_review_result(
        ReviewAnalysisResult(
            overall_score=60,
            summary="sc",
            findings=[
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    title="Lockfile Supply-Chain Warning",
                    description="bad url 1",
                    rule_id="SEC-SUPPLY-CHAIN-001",
                ),
                ReviewFinding(
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    title="Lockfile Supply-Chain Warning",
                    description="bad url 2",
                    rule_id="SEC-SUPPLY-CHAIN-001",
                ),
            ],
        )
    )
    assert len(multi_sc.findings) == 2

    nf = NoiseFilter()
    assert (
        nf.is_style_nit(
            ReviewFinding(
                category=FindingCategory.MAINTAINABILITY,
                severity=FindingSeverity.MEDIUM,
                title="Lowercasing mismatch breaks lookup",
                description="bug",
            )
        )
        is False
    )
    deduped = nf.deduplicate_findings(
        [
            ReviewFinding(
                category=FindingCategory.STYLE,
                severity=FindingSeverity.LOW,
                title="[a/b.py] Issue",
                description="d",
            ),
            ReviewFinding(
                category=FindingCategory.STYLE,
                severity=FindingSeverity.LOW,
                title="[ab.py] Issue",
                description="d",
            ),
        ]
    )
    assert len(deduped) == 2
