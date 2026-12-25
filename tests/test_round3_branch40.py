"""Round 3 Branch 40 regression tests: UI privacy copy, WCAG contrast, and @media print."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_index_html_privacy_copy_options_and_fail_closed_controls():
    html = (REPO_ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")

    assert "Server-side regex and entropy redaction" in html
    assert "Local regex and entropy redaction" not in html
    assert 'role="group" aria-label="Load sample snippet"' in html
    assert 'aria-describedby="delete-confirm-desc"' in html
    assert 'id="delete-confirm-desc"' in html
    for val in ("ini", "shell", "text"):
        assert f'<option value="{val}">' in html
    assert 'id="rules-csv-input" accept=".csv" aria-label="Upload team rules CSV" disabled' in html
    assert 'id="upload-rules-btn" class="btn btn-sm btn-primary" disabled' in html


def test_styles_css_print_contrast_wcag_and_touch_targets():
    css = (REPO_ROOT / "app" / "static" / "styles.css").read_text(encoding="utf-8")
    print_section = css.split("@media print", 1)[1]

    for selector in (
        'section[aria-label="Code submission editor"]',
        ".alert-ok",
        ".alert-warn",
        ".alert-danger",
        ".alert-info",
        ".sev-high",
        ".badge",
        ".code-block",
        ".hint-text",
        ".growth-link",
        ".progress-track",
        ".progress-fill",
    ):
        assert selector in print_section, f"Missing {selector} in @media print"

    assert "color: #111 !important;" in print_section
    assert "min-width: 44px;" in css
    assert "min-height: 44px;" in css
    assert "overflow-wrap: anywhere;" in css
    assert "border-color: #fb7185;" in css
    assert "border-color: #34d399;" in css
