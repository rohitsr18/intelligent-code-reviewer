"""Targeted tests for Branch 15: analyzer secret side-channel redaction, Tarjan O(V+E), linear Maven, crash safety."""

import time

from app.reviewer.arch_linter import RepoArchitecturalLinter
from app.reviewer.dependency_auditor import DependencyAuditor
from app.reviewer.intent_sweeper import IntentArtifactSweeper
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.schema_drift_detector import SchemaContractDriftDetector
from app.reviewer.test_auditor import TestHealthAuditor


def test_zero_secret_leakage_across_all_four_analyzer_side_channels():
    aws = "AK" + "IA1234567890ABCDEF"
    gh = "gh" + "p_" + "A" * 36
    email = "alice" + "@corp-internal.org"
    db_pwd = "SuperSecretDbPass99"

    # 1. DependencyAuditor (version_spec, parsed_version, installed_version, title, description)
    dep_res = DependencyAuditor().audit_dependencies(
        f'{{"name":"x","license":"GPL-3.0 {gh}","dependencies":{{"lodash":"4.17.20-{gh}","readline":"git+https://admin:{db_pwd}@github.com/org/r.git"}}}}',
        filename="package.json",
    )
    dep_json = dep_res.model_dump_json()
    assert gh not in dep_json and gh.upper() not in dep_json
    assert db_pwd not in dep_json

    # 2. IntentArtifactSweeper (suggested_fix + description)
    int_res = IntentArtifactSweeper().verify_intent(
        f'if api_key == "{aws}": breakpoint()\n',
        filename="app.py",
        language="python",
    )
    assert aws not in int_res.model_dump_json()

    # 3. SchemaContractDriftDetector (title, description, suggested_fix)
    drift_res = SchemaContractDriftDetector().detect_drift(
        f"diff --git a/schemas/cfg.py b/schemas/cfg.py\n@@ -1 +1 @@\n+db_url: postgres://admin:{db_pwd}@prod.db/app\n+contact: {email}\n",
        filename="schemas/cfg.py",
    )
    drift_json = drift_res.model_dump_json()
    assert db_pwd not in drift_json
    assert email not in drift_json

    # 4. TestHealthAuditor (TEST-TAUTOLOGY-001 description)
    test_res = TestHealthAuditor().audit_code(
        f'def test_secret():\n    assert "{aws}"\n    assert "{email}"\n',
        filename="tests/test_secret.py",
        language="python",
    )
    test_json = test_res.model_dump_json()
    assert aws not in test_json
    assert email not in test_json


def test_arch_linter_tarjan_handles_k15_fast():
    linter = RepoArchitecturalLinter()
    n = 15
    mods = [f"app/pkg/m{i}.py" for i in range(n)]
    diff_parts = []
    for i in range(n):
        imports = "\n".join(f"+import app.pkg.m{j}" for j in range(n) if j != i)
        diff_parts.append(f"diff --git a/{mods[i]} b/{mods[i]}\n@@ -1 +1 @@\n{imports}\n")
    t0 = time.monotonic()
    res = linter.lint("\n".join(diff_parts))
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"Tarjan regression: {elapsed:.3f}s"
    assert any(f.rule_id == "ARCH-CIRCULAR-IMPORT-001" for f in res.findings)


def test_dependency_auditor_maven_linear_on_unclosed_tags():
    auditor = DependencyAuditor()
    payload = "<dependency>" * 10_000
    t0 = time.monotonic()
    res = auditor.audit_dependencies(payload, filename="pom.xml")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5, f"Maven parser regression: {elapsed:.3f}s"
    assert res.total_dependencies_scanned == 0


def test_all_ast_analyzers_survive_null_bytes_and_malformed_diff():
    SASTScanner().scan("x = 1\x00", language="python")
    IntentArtifactSweeper().sweep_artifacts("x = 1\x00", language="python")
    SchemaContractDriftDetector().detect_drift(
        "class BaseModel:\n    x: int\x00", filename="schemas.py"
    )
    RepoArchitecturalLinter().lint("x = 1\x00", filename="app/core/x.py")
    TestHealthAuditor().audit_code("def test_a(): assert 1\x00", filename="tests/test_a.py")
    # Empty diff block must not raise IndexError
    TestHealthAuditor().audit_diff("diff --git a/")
