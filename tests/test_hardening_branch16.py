"""Targeted tests for Branch 16: static analyzer accuracy, diff parsing, and FixValidator."""

from app.reviewer.arch_linter import RepoArchitecturalLinter
from app.reviewer.dependency_auditor import DependencyAuditor, _is_version_vulnerable
from app.reviewer.fix_validator import FixValidator
from app.reviewer.sast_scanner import SASTScanner
from app.reviewer.schema_drift_detector import SchemaContractDriftDetector
from app.reviewer.test_auditor import TestHealthAuditor


def test_fix_validator_bypasses_and_language_lexing():
    fv = FixValidator()
    assert fv.validate_fix("--- \ndef broken(((", "python").is_valid is False
    assert fv.validate_fix("```python\n```", "python").is_valid is False
    assert fv.validate_fix("def f(x):\n    x = = 1", "python3").is_valid is False
    assert fv.validate_fix('{"a": NaN}', "json").is_valid is False
    assert fv.validate_fix("class A:\n    def f(self):\n        # todo", "python").is_valid is True
    assert fv.validate_fix("fn foo<'a>(x: &'a str) -> &'a str { x }", "rust").is_valid is True
    assert fv.validate_fix("case $x in a) echo hi;; esac", "bash").is_valid is True
    assert fv.validate_fix("echo ${#arr[@]}", "bash").is_valid is True
    assert fv.validate_fix("const a = 1; // don't break", "tsx").is_valid is True
    assert fv.validate_fix("-- don't drop\nSELECT 1;", "sql").is_valid is True
    assert fv.validate_fix("s := `C:\\path\\`", "go").is_valid is True


def test_sast_scanner_sqli_precision_html_kt_and_command_evasions():
    s = SASTScanner()
    # False positives eliminated
    assert (
        s.scan(
            "wallet.withdraw(amount + fee)\ncanvas.draw(x + y)\ndf.filter(a + b)", "python"
        ).total_findings
        == 0
    )
    # Evasions caught
    assert s.scan("subprocess.getoutput(cmd)", "python").total_findings >= 1
    assert s.scan('subprocess.run(cmd, **{"shell": True})', "python").total_findings >= 1
    assert (
        s.scan(
            "<div dangerouslySetInnerHTML={{__html: x}} />", filename="index.html"
        ).total_findings
        >= 1
    )
    assert (
        s.scan(
            'const d = require("fs").readFileSync("../../etc/passwd");', filename="a.js"
        ).total_findings
        >= 1
    )


def test_dependency_auditor_versions_lockfile_spdx_and_deleted_lines():
    assert _is_version_vulnerable("4.17.21 || 4.17.22", "4.17.21") is False
    assert _is_version_vulnerable("4.2.10.1", "4.2.10.2") is True

    aud = DependencyAuditor()
    # Deleted line upgrade must not flag old lodash
    diff = '- "lodash": "4.17.20",\n+ "lodash": "4.17.21",\n'
    assert aud.audit_dependencies(diff, filename="package.json").vulnerable_packages_count == 0
    # SPDX GPL-3.0-only flagged, MIT OR GPL-3.0 allowed
    assert (
        aud.audit_dependencies(
            '{"license": "GPL-3.0-only"}', filename="package.json"
        ).license_violations_count
        == 1
    )
    assert (
        aud.audit_dependencies(
            '{"license": "MIT OR GPL-3.0"}', filename="package.json"
        ).license_violations_count
        == 0
    )
    # package-lock v3 scanned
    lock_v3 = '{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}'
    assert (
        aud.audit_dependencies(lock_v3, filename="package-lock.json").vulnerable_packages_count >= 1
    )


def test_schema_drift_multiline_downgrade_and_cross_file_isolation():
    det = SchemaContractDriftDetector()
    real_mig = "def upgrade():\n    pass\ndef downgrade():\n    op.drop_table('users')\n"
    res = det.detect_drift(real_mig, filename="alembic/versions/001.py")
    assert not any(f.rule_id == "DRIFT-DB-EMPTY-DOWNGRADE-001" for f in res.findings)

    cross_diff = (
        "diff --git a/schemas/user.py b/schemas/user.py\n@@ -1 +1 @@\n-name: str\n"
        "diff --git a/schemas/order.py b/schemas/order.py\n@@ -1 +1 @@\n+name: str\n"
    )
    res2 = det.detect_drift(cross_diff)
    assert any(f.rule_id == "DRIFT-API-REMOVED-FIELD-001" for f in res2.findings)


def test_arch_linter_and_test_auditor_accuracy():
    arch = RepoArchitecturalLinter().lint("from app import api\n", filename="app/core/domain.py")
    assert any(f.rule_id == "ARCH-LAYER-CORE-IMPORT-001" for f in arch.findings)

    ta = TestHealthAuditor()
    assert ta.is_test_file("parser.py", "items = s.split(',')") is False
    assert ta.is_test_file("analytics.py", "df.describe()") is False
    assert (
        ta.audit_diff(
            "diff --git a/README.md b/README.md\n@@ -1 +1 @@\n+# Docs\n"
        ).has_missing_coverage
        is False
    )
    js_res = ta.audit_code(
        "describe('x', () => { it('y', () => { setTimeout(resolve, 1000); }); });",
        filename="a.test.js",
    )
    assert any(f.rule_id == "TEST-JS-SLEEP-001" for f in js_res.findings)
