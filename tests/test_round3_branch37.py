"""Regression tests for Round 3 Branch 37: iterative Tarjan, Popen idx 8, SPDX parser, and analyzer precision."""

import json

from app.reviewer.arch_linter import RepoArchitecturalLinter
from app.reviewer.dependency_auditor import (
    DependencyAuditor,
    _is_spdx_restrictive,
    _parse_version_tuple,
)
from app.reviewer.intent_sweeper import IntentArtifactSweeper
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.schema_drift_detector import SchemaContractDriftDetector
from app.reviewer.test_auditor import TestHealthAuditor


def test_crit04_iterative_tarjan_handles_1100_file_chain_without_recursion_error():
    parts = []
    for i in range(1100):
        nxt = (i + 1) % 1100
        parts.append(
            f"diff --git a/app/m{i}.py b/app/m{i}.py\n"
            f"--- a/app/m{i}.py\n+++ b/app/m{i}.py\n"
            f"@@ -1,1 +1,1 @@\n+from app.m{nxt} import fn\n"
        )
    rep = RepoArchitecturalLinter().lint("\n".join(parts), language="python")
    assert rep.circular_deps_count >= 1


def test_crit05_sast_popen_shell_arg_index_and_yaml_loader():
    sast = SASTScanner()
    # Index 7 is close_fds (SAFE); must NOT fire SEC-PY-CMD-001
    safe_code = (
        "import subprocess\nsubprocess.Popen(['ls'], -1, None, None, None, None, None, True)\n"
    )
    assert not any(
        f.rule_id == "SEC-PY-CMD-001" for f in sast.scan(safe_code, language="python").findings
    )
    # Index 8 is shell (UNSAFE); MUST fire SEC-PY-CMD-001
    unsafe_code = "import subprocess\nsubprocess.Popen(['ls'], -1, None, None, None, None, None, True, True)\n"
    assert any(
        f.rule_id == "SEC-PY-CMD-001" for f in sast.scan(unsafe_code, language="python").findings
    )
    # shell=1 truthy constant
    assert any(
        f.rule_id == "SEC-PY-CMD-001"
        for f in sast.scan(
            "import subprocess\nsubprocess.run('ls', shell=1)\n", language="python"
        ).findings
    )
    # Positional SafeLoader is safe; positional unsafe loader is flagged
    assert not any(
        f.rule_id == "SEC-PY-DESER-002"
        for f in sast.scan(
            "import yaml\nyaml.load(d, yaml.SafeLoader)\n", language="python"
        ).findings
    )
    assert any(
        f.rule_id == "SEC-PY-DESER-002"
        for f in sast.scan("import yaml\nyaml.load(d, NotSafeLoader)\n", language="python").findings
    )


def test_crit06_spdx_boolean_parser_and_huge_version_guard():
    bad = ["GPL-3.0", "GPL-2.0", "AGPL-3.0"]
    assert _is_spdx_restrictive("(MIT OR BSD-3-Clause) AND GPL-3.0", bad) == "GPL-3.0"
    assert _is_spdx_restrictive("PERMIT OR GPL-3.0", bad) == "GPL-3.0"
    assert _is_spdx_restrictive("(MIT AND GPL-3.0) OR GPL-2.0", bad) is not None
    assert _is_spdx_restrictive("MIT OR GPL-3.0", bad) is None
    assert _parse_version_tuple("1." + ("9" * 5000)) is None

    pkg = json.dumps({"name": "demo", "license": "(MIT OR BSD-3-Clause) AND GPL-3.0"})
    res = DependencyAuditor().audit_dependencies(pkg, filename="package.json")
    assert res.license_violations_count >= 1


def test_intent_sweeper_drift_and_test_auditor_precision():
    synth_email = "dev.secret@acme-corp.com"
    rep = IntentArtifactSweeper().verify_intent(
        code_or_diff="diff --git a/app/security/auth.py b/app/security/auth.py\n@@ -1 +1 @@\n+x=1\n",
        context=f"Fix typo by {synth_email}",
        language="python",
    )
    assert rep.scope_drift_detected is True
    assert synth_email not in " ".join(rep.drift_reasons)

    # Safe downgrade() drop_column must NOT trigger CRITICAL drop finding
    mig = (
        "from alembic import op\n"
        "def upgrade():\n"
        "    op.add_column('u', sa.Column('c', sa.String(), nullable=True))\n"
        "def downgrade():\n"
        "    op.drop_column('u', 'c')\n"
    )
    drift = SchemaContractDriftDetector().detect_drift(mig, filename="alembic/versions/001.py")
    assert not any(f.rule_id.startswith("DRIFT-DB-DROP") for f in drift.findings)

    # Dotfiles must not trigger TEST-COV-002
    ta = TestHealthAuditor().audit_diff(
        "diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1 +1 @@\n+*.pyc\n"
    )
    assert not any(f.rule_id == "TEST-COV-002" for f in ta.findings)
