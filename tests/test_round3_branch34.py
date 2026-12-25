"""Regression tests for Round 3 Branch 34: sanitizer ReDoS, bypasses, AST safety, and logging."""

import ast
import json
import logging
import time

from app.core.logging import SafeJsonFormatter, SafeTextFormatter, _scrub_value, setup_logging
from app.reviewer.sast_scanner import SASTScanner
from app.security.sanitizer import CodeSanitizer, redact_snippet


def test_crit02_sanitizer_preserves_python_ast_for_function_call_assignments():
    code = (
        "import os\n"
        "def handle(user_cmd):\n"
        "    token = fetch_token()\n"
        "    auth_token = get_secret(env='prod')\n"
        "    os.system(user_cmd)\n"
        "    return token, auth_token\n"
    )
    san = CodeSanitizer().sanitize(code)
    ast.parse(san.sanitized_code)
    findings = SASTScanner().scan(san.sanitized_code, language="python").findings
    assert any("SEC-PY-CMD" in f.rule_id for f in findings)


def test_high01_email_regex_redos_linear_under_budget():
    payload = "1." * 20_000
    t0 = time.perf_counter()
    res = CodeSanitizer().sanitize(payload)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"email regex took {elapsed:.3f}s (expected < 0.5s)"
    assert res.has_pii is False


def test_high02_and_high03_placeholder_uri_multiline_and_query_bypasses():
    real_pw = "RealProd_" + "SecretValue_12345"
    raw = (
        f"api_key = \"os.environ.get('X') or '{real_pw}'\"\n"
        f'password = "YOUR_{real_pw}"\n'
        f'secret = "dummy_{real_pw}"\n'
        f'dsn = "REALPASS_a://b:<REDACTED_DB_PWD:1>@db"\n'
        f'db = "postgres://admin:pa/ss_{real_pw}@db.internal/app"\n'
        f'url = "https://example.org/hook?api_key={real_pw}&ok=1"\n'
        f'token := "{real_pw}"\n'
        f'pwd = b"{real_pw}"\n'
        f'multi_secret = """\n{real_pw}\nline2\n"""\n'
    )
    san = CodeSanitizer().sanitize(raw)
    assert real_pw not in san.sanitized_code
    assert "REALPASS_a" not in san.sanitized_code

    # Legitimate placeholders remain untouched
    clean = 'key = "os.environ.get(\'API_KEY\')"\npwd = "$DB_PASSWORD"\n'
    assert CodeSanitizer().sanitize(clean).has_secrets is False


def test_unclosed_pem_block_redacted_linearly():
    raw = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Y3yZ2k\nABCD1234EFGH5678\n\nx = 1\n"
    res = CodeSanitizer().sanitize(raw)
    assert res.has_secrets is True
    assert "MIIEowIBAAKCAQEA0Y3yZ2k" not in res.sanitized_code
    assert "x = 1" in res.sanitized_code

    t0 = time.perf_counter()
    CodeSanitizer().sanitize("-----BEGIN PRIVATE KEY-----\n" * 1_500)
    assert (time.perf_counter() - t0) < 0.5


def test_logging_scrubs_dict_keys_caps_depth_and_escapes_crlf():
    synth_key = "AKIA" + "IOSFODNN7EXAMPLE"
    deep = {"a": {}}
    curr = deep["a"]
    for _ in range(25):
        curr["n"] = {}
        curr = curr["n"]

    scrubbed = _scrub_value({synth_key: "val", "deep": deep, "x-api-key": "123"})
    assert synth_key not in json.dumps(scrubbed)
    assert scrubbed["x-api-key"] == "<REDACTED_LOG_FIELD>"
    assert "MAX_DEPTH_EXCEEDED" in json.dumps(scrubbed)

    txt_fmt = SafeTextFormatter("%(message)s")
    rec = logging.LogRecord(
        "t", logging.INFO, __file__, 1, f"line1\r\nforged {synth_key}", (), None
    )
    out = txt_fmt.format(rec)
    assert "\r" not in out and "\n" not in out
    assert synth_key not in out

    root = logging.getLogger()
    old_handlers = list(root.handlers)
    try:
        setup_logging("INVALID_LEVEL", json_format=True)
        assert isinstance(root.handlers[0].formatter, SafeJsonFormatter)
    finally:
        root.handlers = old_handlers
    assert synth_key not in (redact_snippet(f"key={synth_key}") or "")
