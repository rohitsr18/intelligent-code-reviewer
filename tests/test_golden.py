"""Deterministic UI Golden Tests (design tokens, WCAG contrast ratios, responsive layout & DOM contract)."""

import json
import re
from pathlib import Path

import pytest

BASELINE_PATH = Path("tests/golden/ui_golden_baseline.json")
HTML_PATH = Path("app/static/index.html")
CSS_PATH = Path("app/static/styles.css")


def _luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(c1: str, c2: str) -> float:
    l1, l2 = sorted((_luminance(c1), _luminance(c2)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def _extract_css_tokens(css: str) -> dict:
    return {
        m.group(1): m.group(2).strip() for m in re.finditer(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", css)
    }


@pytest.mark.golden
def test_golden_theme_tokens_and_wcag_contrast():
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    css = CSS_PATH.read_text(encoding="utf-8")
    tokens = _extract_css_tokens(css)

    assert f"color-scheme: {baseline['theme']['color_scheme']};" in css
    for name, expected in baseline["theme"]["tokens"].items():
        assert (
            tokens.get(name) == expected
        ), f"Golden token drift for {name}: got {tokens.get(name)!r}, expected {expected!r}"

    mins = baseline["theme"]["min_contrast"]
    assert (
        _contrast(tokens["--text-primary"], tokens["--bg-surface"])
        >= mins["text_primary_on_surface"]
    )
    assert (
        _contrast(tokens["--text-muted"], tokens["--bg-elevated"]) >= mins["text_muted_on_elevated"]
    )
    assert _contrast("#ffffff", tokens["--accent-strong"]) >= mins["btn_primary_on_strong"]
    assert _contrast("#ffffff", tokens["--accent-hover"]) >= mins["btn_primary_on_hover"]
    assert (
        _contrast(tokens["--border-subtle"], tokens["--bg-elevated"])
        >= mins["border_subtle_on_elevated"]
    )
    assert (
        _contrast(tokens["--border-strong"], tokens["--bg-elevated"])
        >= mins["border_strong_on_elevated"]
    )


@pytest.mark.golden
def test_golden_responsive_breakpoints_print_and_motion():
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    css = CSS_PATH.read_text(encoding="utf-8")
    resp = baseline["responsive"]

    for width in resp["min_widths_px"]:
        assert f"min-width: {width}px" in css
    assert f"scroll-padding-top: {resp['scroll_padding_top']};" in css
    assert resp["studio_grid_desktop"] in css
    if resp["requires_panel_min_width_zero"]:
        assert "min-width: 0;" in css
    if resp["requires_print_stylesheet"]:
        assert "@media print" in css
    if resp["requires_reduced_motion"]:
        assert "prefers-reduced-motion: reduce" in css


@pytest.mark.golden
def test_golden_dom_landmarks_controls_and_tables():
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    html = HTML_PATH.read_text(encoding="utf-8")
    spec = baseline["landmarks_and_tabs"]

    for tab in spec["tabs"]:
        assert f'id="tab-{tab}"' in html
        assert f'aria-labelledby="tab-{tab}"' in html
    assert html.count('<caption class="sr-only">') == spec["tables_with_caption_and_scope"]
    assert html.count('class="star-btn"') == spec["star_buttons"]
    for ctrl_id in spec["required_controls"]:
        assert f'id="{ctrl_id}"' in html
