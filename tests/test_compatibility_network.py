"""Compatibility & Network Tests — Encodings, line endings, Unicode paths, timeouts, offline/5xx resilience."""

from unittest.mock import MagicMock, patch

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from httpx import AsyncClient

from app.analytics.csv_parser import parse_rules_csv
from app.auth.iap import get_iap_public_keys, reset_jwk_cache
from app.integrations.github_client import GitHubAppClient
from app.integrations.gitlab_client import GitLabClient
from app.reviewer.diff_utils import split_unified_diff, unquote_git_path
from app.reviewer.engine import GeminiReviewEngine


def _ephemeral_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


@pytest.mark.compat
@pytest.mark.asyncio
async def test_compat_line_endings_encodings_and_unicode_filenames(async_client: AsyncClient):
    # CRLF, CR-only, UTF-8 BOM, CJK/accented/RTL-safe filenames
    for name, code in (
        ("win_crlf.py", "def f(x):\r\n    return x + 1\r\n"),
        ("mac_lf.py", "def g(x):\n    return x * 2\n"),
        ("src/模块/calc.py", "def h():\n    return 42\n"),
    ):
        res = await async_client.post(
            "/api/v1/review/submit",
            json={"code": code, "language": "python", "filename": name},
        )
        assert res.status_code == 201, f"Failed for {name}"

    # CSV UTF-8 BOM + CRLF line endings
    bom_crlf_csv = (
        "\ufeffrule_id,title,language,category,severity,pattern_or_anti_pattern,guidance,tags\r\n"
        "CMP-01,CRLF Rule,python,style,low,foo,bar,compat\r\n"
    )
    parsed = parse_rules_csv(bom_crlf_csv)
    assert parsed.imported_count == 1

    # C-quoted UTF-8 git path (café.py)
    assert unquote_git_path('"src/caf\\303\\251.py"') == "src/café.py"
    parsed_diff = split_unified_diff(
        'diff --git "a/src/caf\\303\\251.py" "b/src/caf\\303\\251.py"\r\n'
        '--- "a/src/caf\\303\\251.py"\r\n'
        '+++ "b/src/caf\\303\\251.py"\r\n'
        "@@ -1,1 +1,1 @@\r\n"
        "+x = 1\r\n"
    )
    assert len(parsed_diff) == 1
    assert parsed_diff[0].display_path == "src/café.py"


@pytest.mark.compat
@pytest.mark.asyncio
async def test_network_scm_timeout_offline_and_5xx_handling():
    pem = _ephemeral_rsa_pem()

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("simulated flaky 4G timeout")

    def error_503_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"message": "Service Unavailable"})

    gh_timeout = GitHubAppClient(
        app_id="1",
        private_key_pem=pem,
        transport=httpx.MockTransport(timeout_handler),
    )
    with pytest.raises(httpx.ConnectTimeout):
        await gh_timeout.get_installation_token(1)

    gl_503 = GitLabClient(
        access_token="tok",
        transport=httpx.MockTransport(error_503_handler),
    )
    pub = await gl_503.post_mr_review(
        project_path="org/repo",
        mr_iid=3,
        summary_body="summary",
        verdict="COMMENT",
        comments=[],
        diff_refs={},
    )
    assert pub.summary_posted is False
    assert any("503" in e for e in pub.errors)


@pytest.mark.compat
@pytest.mark.asyncio
async def test_network_gemini_offline_fallback_and_iap_outage_handling():
    # GeminiReviewEngine offline client falls back safely without crashing or poisoning cache
    engine = GeminiReviewEngine()
    engine._get_client = MagicMock(return_value=None)
    before_keys = set(engine.cache._cache.keys())
    res = await engine.analyze(
        "def f(x): return eval(x)", language="python", filename="compat_offline.py"
    )
    assert res.is_fallback is True
    assert set(engine.cache._cache.keys()) == before_keys

    # IAP JWK fetch fails cleanly (HTTP 503) when offline with empty cache
    reset_jwk_cache()
    try:
        with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("offline")):
            with pytest.raises(HTTPException) as exc_info:
                await get_iap_public_keys(force_refresh=True)
            assert exc_info.value.status_code == 503
    finally:
        reset_jwk_cache()
