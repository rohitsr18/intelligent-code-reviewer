from unittest.mock import patch
import re
import pytest
from fastapi.testclient import TestClient
from app.main import app


@pytest.fixture
def client():
    return TestClient(app)


def test_root_endpoint_serves_html_ui(client: TestClient):
    """GET / should serve the self-hosted, CSP-strict web UI."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    html = response.text
    assert "Code Sarathi" in html
    assert "v1.0.0" in html
    assert "Run Review" in html
    assert "Privacy Notice:" in html
    assert "advisory feedback only" in html


def test_ui_alias_endpoint_serves_html(client: TestClient):
    """GET /ui should serve the same interactive web UI."""
    response = client.get("/ui")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Code Sarathi" in response.text


def test_strict_csp_and_security_headers_on_web_ui(client: TestClient):
    """Security headers must enforce strict zero-CDN, no-unsafe-inline CSP."""
    response = client.get("/")
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
    assert response.headers.get("x-xss-protection") == "0"
    assert "max-age=" in response.headers.get("strict-transport-security", "")

    csp = response.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "font-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp
    assert "cdn.tailwindcss.com" not in csp
    assert "fonts.googleapis.com" not in csp


def test_static_assets_served_with_expected_content_types(client: TestClient):
    """Self-hosted HTML, CSS, and JS assets under /static/ must be served cleanly."""
    html_res = client.get("/static/index.html")
    assert html_res.status_code == 200
    assert "text/html" in html_res.headers["content-type"]

    css_res = client.get("/static/styles.css")
    assert css_res.status_code == 200
    assert "text/css" in css_res.headers["content-type"]
    assert "prefers-reduced-motion" in css_res.text
    assert ":focus-visible" in css_res.text

    js_res = client.get("/static/app.js")
    assert js_res.status_code == 200
    assert "javascript" in js_res.headers["content-type"]


def test_missing_ui_file_returns_404(client: TestClient):
    """When the static index.html is missing, the endpoint gracefully returns 404."""
    with patch("os.path.exists", return_value=False):
        response = client.get("/")
        assert response.status_code == 404
        assert response.json()["detail"] == "Web UI not found"


def test_zero_cdn_zero_inline_handlers_and_clean_copy(client: TestClient):
    """index.html must have no external CDNs, inline scripts, inline handlers, or raw LaTeX."""
    html = client.get("/").text
    assert "cdn.tailwindcss.com" not in html
    assert "fonts.googleapis.com" not in html
    assert "fonts.gstatic.com" not in html
    assert "$\\ge$" not in html
    assert "≥ 85" in html
    # No inline event handlers (onclick=, onchange=, etc.)
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
    # Only external script tags with src="/static/..."
    script_tags = re.findall(r"<script\b[^>]*>", html, re.IGNORECASE)
    assert len(script_tags) == 1
    assert 'src="/static/app.js"' in script_tags[0]


def test_app_js_uses_safe_dom_apis_and_no_fake_auth(client: TestClient):
    """app.js must avoid innerHTML, inline alerts, spoofed IAP headers, and relative URLs."""
    js = client.get("/static/app.js").text
    assert ".innerHTML" not in js
    assert "outerHTML" not in js
    assert "document.write(" not in js
    assert "X-Goog-Authenticated-User-Email" not in js
    assert "alert(" not in js
    assert "confirm(" not in js
    assert "isSafeHttpUrl" in js
    assert "new URL(raw.trim())" in js
    assert "AbortController" in js
    assert "Offline" in js
    assert "FileReader" in js
    assert "loadCodeFromFile" in js
    assert "MAX_UPLOAD_BYTES" in js


def test_ui_workflows_tabs_upload_and_accessibility_elements(client: TestClient):
    """Verify Review Studio, History/GDPR, Growth, Team Rules tabs and ARIA markup."""
    html = client.get("/").text

    # Four workspace tabs & panels
    for tab in ("studio", "history", "growth", "rules"):
        assert f'data-tab="{tab}"' in html
        assert f'id="panel-{tab}"' in html

    # Editable filename + separate upload control + PR context + min severity
    assert 'id="code-filename"' in html
    assert "readonly" not in html
    assert 'id="local-file-picker"' in html
    assert 'type="file"' in html
    assert 'id="upload-file-btn"' in html
    assert "Upload File" in html
    assert 'id="code-context"' in html
    assert 'id="min-severity"' in html
    assert 'id="cancel-btn"' in html
    assert 'id="file-loaded-pill"' in html
    assert 'id="code-editor-zone"' in html

    # GDPR Privacy & Rules UI
    assert 'id="export-data-btn"' in html
    assert 'id="delete-data-btn"' in html
    assert 'id="confirm-delete-btn"' in html
    assert 'id="rules-csv-input"' in html
    assert 'id="upload-rules-btn"' in html

    # Accessibility roles & feedback elements
    assert 'role="tablist"' in html
    assert 'role="radiogroup"' in html
    assert 'id="star-rating"' in html
    assert 'id="feedback-comment-container"' in html
    assert 'id="feedback-comment"' in html
    assert 'id="send-feedback-btn"' in html
    assert 'id="rating-label"' in html
    assert "Ratings train team-specific historical rules in BigQuery" not in html


def test_wcag_aa_contrast_keyboard_and_workflows_branch20(client: TestClient):
    """Verify Branch 20 WCAG 2.1 AA, race-guard, security alert, and workflow upgrades."""
    html = client.get("/").text
    css = client.get("/static/styles.css").text
    js = client.get("/static/app.js").text

    # HTML a11y & new UI workflows
    assert 'class="skip-link"' in html
    assert 'name="color-scheme" content="dark"' in html
    assert 'rel="icon" type="image/svg+xml"' in html
    assert 'id="review-status-live"' in html
    assert 'aria-labelledby="tab-studio"' in html
    assert 'aria-describedby="editor-shortcut-hint"' in html
    assert '<th scope="col">' in html
    assert '<caption class="sr-only">' in html
    assert "☆" in html
    assert 'id="export-md-btn"' in html
    assert 'id="export-json-btn"' in html
    assert 'id="print-report-btn"' in html
    assert 'id="history-lang-filter"' in html
    assert 'id="history-prev-btn"' in html
    assert 'id="history-next-btn"' in html
    assert 'id="growth-weaknesses"' in html
    assert 'id="growth-score-history"' in html
    assert 'id="rules-errors-list"' in html

    # CSS contrast, layout, and print styles
    assert "color-scheme: dark;" in css
    assert "--accent-hover: #4338ca;" in css
    assert "--border-subtle: #5b6b82;" in css
    assert "--border-strong: #64748b;" in css
    assert "scroll-padding-top:" in css
    assert "min-width: 0;" in css
    assert "@media print" in css

    # JS safety, concurrency guards, alerts, and backend-wired flows
    assert 'parsed.protocol === "https:"' in js
    assert "http:" not in js.split("function isSafeHttpUrl")[1].split("}")[0]
    assert 'data.status !== "ready"' in js
    assert "supply_chain_warnings" in js
    assert "prompt-guard-blocked" in js
    assert "loadCurrentSession" in js
    assert "openHistoryReview" in js
    assert "exportReportMarkdown" in js
    assert "dragDepth" in js
    assert "onTabKeydown" in js
    assert "onStarKeydown" in js
    assert "state.activeAbortController || $(\"submit-btn\").disabled" in js

