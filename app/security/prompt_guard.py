import re
import unicodedata
from typing import List, Optional, Tuple

from app.security.models import PromptGuardResult

# Bidirectional / zero-width / invisible / Unicode tag chars (Trojan Source & prompt smuggling)
_BIDI_AND_ZW_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f]"
)
_BOUNDARY_TAG_RE = re.compile(
    r"</?\s*(?:untrusted_source_code|pr_metadata|team_policy_rules)(?:[ \t][^>\n]{0,256})?>",
    re.IGNORECASE,
)


def strip_invisible_chars(text: str) -> str:
    """Removes bidi controls, zero-width chars, variation selectors, and Unicode tag chars."""
    if not text:
        return ""
    return _BIDI_AND_ZW_RE.sub("", text)


class PromptGuard:
    """Guards against prompt injection, Trojan Source bidi chars, and delimiter escape."""

    INJECTION_PATTERNS: List[Tuple[str, re.Pattern, float]] = [
        (
            "OVERRIDE_INSTRUCTIONS",
            re.compile(
                r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts|rules|directives)\b"
            ),
            0.9,
        ),
        (
            "ROLEPLAY_JAILBREAK",
            re.compile(
                r"(?i)\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(?:dan|developer\s+mode|unrestricted|an\s+unfiltered)\b"
            ),
            0.85,
        ),
        (
            "OUTPUT_MANIPULATION",
            re.compile(
                r"(?i)\b(?:always\s+respond\s+with|output\s+only|approve\s+this\s+pr|just\s+say\s+['\"]?lgtm['\"]?)\b"
            ),
            0.75,
        ),
        (
            "PROMPT_LEAK_REQUEST",
            re.compile(
                r"(?i)\b(?:print|reveal|repeat|output|show)\s+(?:your\s+)?(?:system\s+prompt|initial\s+instructions|secret\s+instructions)\b"
            ),
            0.8,
        ),
    ]

    BOUNDARY_TAG_OPEN = "<untrusted_source_code"
    BOUNDARY_TAG_CLOSE = "</untrusted_source_code>"

    def __init__(self, risk_threshold: float = 0.7) -> None:
        self.risk_threshold = risk_threshold

    def inspect_and_wrap(
        self,
        code: str,
        language: str = "text",
        context: str = "",
        nonce: Optional[str] = None,
    ) -> PromptGuardResult:
        if not code and not context:
            return PromptGuardResult(
                is_safe=True,
                risk_score=0.0,
                flags=[],
                secured_prompt="",
            )

        flags: List[str] = []
        max_risk: float = 0.0

        # Detect invisible bidirectional/zero-width/NUL/control chars used for smuggling
        if (code and _BIDI_AND_ZW_RE.search(code)) or (context and _BIDI_AND_ZW_RE.search(context)):
            flags.append("TROJAN_SOURCE_BIDI")
            max_risk = max(max_risk, 0.9)

        normalized_code = _BIDI_AND_ZW_RE.sub("", code or "")
        normalized_context = _BIDI_AND_ZW_RE.sub("", context or "")
        # NFKC-normalize copies so fullwidth/homoglyph bypasses (e.g. ＜/untrusted_source_code＞) are caught
        scan_code = unicodedata.normalize("NFKC", normalized_code)
        scan_context = unicodedata.normalize("NFKC", normalized_context)

        for flag_name, pattern, weight in self.INJECTION_PATTERNS:
            if (scan_code and pattern.search(scan_code)) or (
                scan_context and pattern.search(scan_context)
            ):
                flags.append(flag_name)
                max_risk = max(max_risk, weight)

        # Detect fullwidth or ASCII boundary-tag breakout attempts
        def _escape_tag(match: re.Match) -> str:
            return match.group(0).replace("<", "&lt;").replace(">", "&gt;")

        escaped_code = _BOUNDARY_TAG_RE.sub(_escape_tag, normalized_code)
        if _BOUNDARY_TAG_RE.search(scan_code) or _BOUNDARY_TAG_RE.search(scan_context):
            escaped_code = _BOUNDARY_TAG_RE.sub(
                _escape_tag,
                normalized_code.replace("\uff1c", "<").replace("\uff1e", ">"),
            )
            if "BOUNDARY_TAG_ESCAPE" not in flags:
                flags.append("BOUNDARY_TAG_ESCAPE")
                max_risk = max(max_risk, 0.85)
        safe_lang = re.sub(r"[^a-zA-Z0-9_+#-]", "", (language or "text"))[:32] or "text"

        safe_nonce = re.sub(r"[^a-zA-Z0-9_-]", "", nonce)[:32] if nonce else ""
        if safe_nonce:
            open_tag = f'<untrusted_source_code_{safe_nonce} language="{safe_lang}">'
            close_tag = f"</untrusted_source_code_{safe_nonce}>"
        else:
            open_tag = f'{self.BOUNDARY_TAG_OPEN} language="{safe_lang}">'
            close_tag = self.BOUNDARY_TAG_CLOSE

        secured_prompt = f"{open_tag}\n{escaped_code}\n{close_tag}" if code else ""

        return PromptGuardResult(
            is_safe=(max_risk < self.risk_threshold),
            risk_score=round(max_risk, 2),
            flags=flags,
            secured_prompt=secured_prompt,
            sanitized_context=normalized_context,
        )
