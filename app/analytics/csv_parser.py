import csv
import io
import re
from typing import List, Set

from app.analytics.models import (
    HistoricalRule,
    RuleCategory,
    RuleIngestResult,
    RuleSeverity,
)
from app.security.prompt_guard import PromptGuard, strip_invisible_chars
from app.security.sanitizer import CodeSanitizer

MAX_CSV_ROWS = 500
MAX_RULE_FIELD_LENGTH = 1000
MAX_SHORT_FIELD_LENGTH = 64
MAX_TAGS_FIELD_LENGTH = 1024
MAX_TAGS_PER_RULE = 20
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MULTILINE_WS_RE = re.compile(r"[\r\n\t]+")


def neutralize_csv_cell(value: str) -> str:
    """Escapes spreadsheet formula triggers (including leading whitespace/newlines) for CSV exports."""
    if not value:
        return value
    if value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    stripped_lead = value.lstrip(" \t\r\n")
    if stripped_lead and stripped_lead.startswith(("=", "+", "-", "@")):
        return f"'{value}"
    return value


def _clean_text(value: str, *, allow_spaces_for_newlines: bool = True) -> str:
    text = strip_invisible_chars(value or "")
    if allow_spaces_for_newlines:
        text = _MULTILINE_WS_RE.sub(" ", text)
    text = _CONTROL_CHARS_RE.sub("", text)
    return text.strip()


def _parse_tags(raw_tags: str, sanitizer: CodeSanitizer) -> List[str]:
    if not raw_tags:
        return []
    cleaned_raw = _clean_text(raw_tags, allow_spaces_for_newlines=False)[:MAX_TAGS_FIELD_LENGTH]
    delimiter = "|" if "|" in cleaned_raw else (";" if ";" in cleaned_raw else ",")
    # Bound split count before iteration to avoid CPU/memory amplification
    parts = cleaned_raw.split(delimiter, MAX_TAGS_PER_RULE)
    tags: List[str] = []
    seen: Set[str] = set()
    for part in parts[:MAX_TAGS_PER_RULE]:
        tag = _clean_text(part, allow_spaces_for_newlines=False).lower()[:64]
        if not tag:
            continue
        tag = sanitizer.sanitize(tag).sanitized_code[:64]
        if tag and tag not in seen:
            seen.add(tag)
            tags.append(tag)
    return tags


def parse_rules_csv(
    csv_content: str,
    created_by: str = "system",
) -> RuleIngestResult:
    """Parses, validates, sanitizes, and prompt-guards CSV team historical rules."""
    if not csv_content:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=["CSV payload is empty"],
            imported_rules=[],
        )

    # Strip optional UTF-8 BOM (Excel exports) before checking emptiness or header names
    normalized_content = csv_content.lstrip("\ufeff")
    if not normalized_content.strip():
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=["CSV payload is empty"],
            imported_rules=[],
        )

    # Reject NUL bytes cleanly before csv.DictReader (which raises csv.Error)
    if "\x00" in normalized_content:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=["CSV payload contains forbidden NUL byte"],
            imported_rules=[],
        )

    stream = io.StringIO(normalized_content, newline="")
    reader = csv.DictReader(stream)

    if not reader.fieldnames:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=["Missing header row in CSV"],
            imported_rules=[],
        )

    normalized_headers: List[str] = []
    seen_headers: Set[str] = set()
    duplicate_headers: List[str] = []
    for raw_name in reader.fieldnames:
        key = strip_invisible_chars(raw_name or "").strip().lower()
        if not key:
            continue
        if key in seen_headers:
            duplicate_headers.append(key)
        seen_headers.add(key)
        normalized_headers.append(key)

    if duplicate_headers:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=[
                f"Duplicate columns in CSV header: {', '.join(sorted(set(duplicate_headers)))}"
            ],
            imported_rules=[],
        )

    required_headers = {"rule_id", "title", "pattern_or_anti_pattern", "guidance"}
    missing = required_headers - seen_headers
    if missing:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=[f"Missing required columns in CSV header: {', '.join(sorted(missing))}"],
            imported_rules=[],
        )

    sanitizer = CodeSanitizer()
    guard = PromptGuard()

    imported_rules: List[HistoricalRule] = []
    seen_rule_ids: Set[str] = set()
    errors: List[str] = []
    total_rows = 0
    rejected_count = 0
    overflow_skipped = 0

    try:
        raw_rows = list(enumerate(reader, start=2))
    except csv.Error as csv_err:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=[f"Malformed CSV payload: {str(csv_err)[:120]}"],
            imported_rules=[],
        )

    for line_num, row in raw_rows:
        # Skip completely empty blank lines
        if not row or not any((v or "").strip() for k, v in row.items() if k is not None):
            extra_vals = row.get(None) if row else None
            if not extra_vals or not any((v or "").strip() for v in extra_vals):
                continue

        total_rows += 1
        if total_rows > MAX_CSV_ROWS:
            overflow_skipped += 1
            continue

        # Reject rows with extra unmapped columns instead of silently dropping data
        extra_cols = row.get(None)
        if extra_cols and any((v or "").strip() for v in extra_cols):
            rejected_count += 1
            errors.append(f"Row {line_num}: row contains unexpected extra columns")
            continue

        # Block persistent prompt injection & Trojan Source bidi on RAW values BEFORE stripping invisible chars
        raw_joined = "\n".join(str(v or "") for k, v in row.items() if k is not None)
        raw_guard = guard.inspect_and_wrap(code=raw_joined, language="text")
        if not raw_guard.is_safe:
            rejected_count += 1
            errors.append(
                f"Row {line_num}: rejected due to potential prompt injection ({', '.join(raw_guard.flags)})"
            )
            continue

        clean_row = {
            strip_invisible_chars(k).strip().lower(): _clean_text(v or "")
            for k, v in row.items()
            if k is not None and k.strip()
        }

        rule_id = _clean_text(clean_row.get("rule_id", ""), allow_spaces_for_newlines=False)
        title = clean_row.get("title", "")
        pattern = clean_row.get("pattern_or_anti_pattern", "")
        guidance = clean_row.get("guidance", "")
        raw_language = _clean_text(
            clean_row.get("language", "all") or "all", allow_spaces_for_newlines=False
        )
        raw_cat = _clean_text(
            clean_row.get("category", "architecture") or "architecture",
            allow_spaces_for_newlines=False,
        ).lower()
        raw_sev = _clean_text(
            clean_row.get("severity", "medium") or "medium", allow_spaces_for_newlines=False
        ).lower()
        raw_tags = clean_row.get("tags", "")

        if not rule_id or not title or not pattern or not guidance:
            rejected_count += 1
            errors.append(
                f"Row {line_num}: rule_id, title, pattern_or_anti_pattern, and guidance cannot be empty"
            )
            continue

        if len(rule_id) > MAX_SHORT_FIELD_LENGTH or len(raw_language) > MAX_SHORT_FIELD_LENGTH:
            rejected_count += 1
            errors.append(
                f"Row {line_num}: rule_id or language exceeds maximum length of {MAX_SHORT_FIELD_LENGTH} characters"
            )
            continue

        if len(raw_cat) > MAX_SHORT_FIELD_LENGTH or len(raw_sev) > MAX_SHORT_FIELD_LENGTH:
            rejected_count += 1
            errors.append(
                f"Row {line_num}: category or severity exceeds maximum length of {MAX_SHORT_FIELD_LENGTH} characters"
            )
            continue

        if len(raw_tags) > MAX_TAGS_FIELD_LENGTH:
            rejected_count += 1
            errors.append(
                f"Row {line_num}: tags exceeds maximum length of {MAX_TAGS_FIELD_LENGTH} characters"
            )
            continue

        if any(len(val) > MAX_RULE_FIELD_LENGTH for val in (title, pattern, guidance)):
            rejected_count += 1
            errors.append(
                f"Row {line_num}: field exceeds maximum allowed length of {MAX_RULE_FIELD_LENGTH} characters"
            )
            continue

        # Block persistent prompt injection across ALL text fields (including rule_id, language, tags)
        guard_check = guard.inspect_and_wrap(
            code=f"{rule_id}\n{raw_language}\n{raw_tags}\n{title}\n{pattern}\n{guidance}",
            language="text",
        )
        if not guard_check.is_safe:
            rejected_count += 1
            errors.append(
                f"Row {line_num}: rejected due to potential prompt injection ({', '.join(guard_check.flags)})"
            )
            continue

        # Scrub any accidentally embedded credentials/PII before BigQuery storage
        safe_rule_id = sanitizer.sanitize(rule_id).sanitized_code
        if safe_rule_id != rule_id:
            rejected_count += 1
            errors.append(f"Row {line_num}: rule_id must not contain secrets or PII")
            continue

        title = sanitizer.sanitize(title).sanitized_code
        pattern = sanitizer.sanitize(pattern).sanitized_code
        guidance = sanitizer.sanitize(guidance).sanitized_code
        language = sanitizer.sanitize(raw_language).sanitized_code.lower() or "all"
        if "<redacted" in language:
            rejected_count += 1
            errors.append(f"Row {line_num}: language must not contain secrets or PII")
            continue

        if raw_cat == "bugs":
            raw_cat = "bug"

        try:
            category = RuleCategory(raw_cat)
        except ValueError:
            rejected_count += 1
            errors.append(f"Row {line_num}: invalid category '{raw_cat[:32]}'")
            continue

        try:
            severity = RuleSeverity(raw_sev)
        except ValueError:
            rejected_count += 1
            errors.append(f"Row {line_num}: invalid severity '{raw_sev[:32]}'")
            continue

        tags = _parse_tags(raw_tags, sanitizer)

        norm_id = rule_id.upper()
        if norm_id in seen_rule_ids:
            rejected_count += 1
            errors.append(f"Row {line_num}: duplicate rule_id '{norm_id}' in CSV upload")
            continue

        try:
            rule = HistoricalRule(
                rule_id=rule_id,
                title=title,
                language=language,
                category=category,
                severity=severity,
                pattern_or_anti_pattern=pattern,
                guidance=guidance,
                tags=tags,
                is_active=True,
                created_by=created_by,
            )
            seen_rule_ids.add(rule.rule_id)
            imported_rules.append(rule)
        except Exception as e:
            rejected_count += 1
            errors.append(f"Row {line_num}: validation failed ({type(e).__name__})")

    if overflow_skipped > 0:
        rejected_count += overflow_skipped
        errors.append(
            f"Exceeded maximum allowed row limit ({MAX_CSV_ROWS} rows); {overflow_skipped} remaining row(s) skipped."
        )

    return RuleIngestResult(
        total_rows=total_rows,
        imported_count=len(imported_rules),
        rejected_count=rejected_count,
        errors=errors,
        imported_rules=imported_rules,
    )
