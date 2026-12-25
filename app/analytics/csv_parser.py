import csv
import io
import re
from typing import List
from app.analytics.models import (
    HistoricalRule,
    RuleCategory,
    RuleSeverity,
    RuleIngestResult,
)
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import CodeSanitizer

MAX_CSV_ROWS = 500
MAX_RULE_FIELD_LENGTH = 1000
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def neutralize_csv_cell(value: str) -> str:
    """Escapes spreadsheet formula triggers for safe CSV exports."""
    if value and value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _parse_tags(raw_tags: str) -> List[str]:
    if not raw_tags:
        return []
    delimiter = "|" if "|" in raw_tags else (";" if ";" in raw_tags else ",")
    return [t.strip().lower()[:64] for t in raw_tags.split(delimiter) if t.strip()][:20]


def parse_rules_csv(
    csv_content: str,
    created_by: str = "system",
) -> RuleIngestResult:
    """Parses, validates, sanitizes, and prompt-guards CSV team historical rules."""
    if not csv_content or not csv_content.strip():
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=["CSV payload is empty"],
            imported_rules=[],
        )

    stream = io.StringIO(csv_content.strip())
    reader = csv.DictReader(stream)

    if not reader.fieldnames:
        return RuleIngestResult(
            total_rows=0,
            imported_count=0,
            rejected_count=0,
            errors=["Missing header row in CSV"],
            imported_rules=[],
        )

    required_headers = {"rule_id", "title", "pattern_or_anti_pattern", "guidance"}
    normalized_fieldnames = {f.strip().lower(): f for f in reader.fieldnames if f}
    missing = required_headers - set(normalized_fieldnames.keys())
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
    errors: List[str] = []
    total_rows = 0

    for line_num, row in enumerate(reader, start=2):
        total_rows += 1
        if total_rows > MAX_CSV_ROWS:
            errors.append(f"Exceeded maximum allowed row limit ({MAX_CSV_ROWS} rows); remaining rows skipped.")
            break

        clean_row = {
            k.strip().lower(): _CONTROL_CHARS_RE.sub("", v.strip()) if v else ""
            for k, v in row.items()
            if k
        }

        rule_id = clean_row.get("rule_id", "")
        title = clean_row.get("title", "")
        pattern = clean_row.get("pattern_or_anti_pattern", "")
        guidance = clean_row.get("guidance", "")

        if not rule_id or not title or not pattern or not guidance:
            errors.append(
                f"Row {line_num}: rule_id, title, pattern_or_anti_pattern, and guidance cannot be empty"
            )
            continue

        if any(len(val) > MAX_RULE_FIELD_LENGTH for val in (rule_id, title, pattern, guidance)):
            errors.append(
                f"Row {line_num}: field exceeds maximum allowed length of {MAX_RULE_FIELD_LENGTH} characters"
            )
            continue

        # Block persistent prompt injection inside team rules
        guard_check = guard.inspect_and_wrap(
            code=f"{title}\n{pattern}\n{guidance}",
            language="text",
        )
        if not guard_check.is_safe:
            errors.append(
                f"Row {line_num}: rejected due to potential prompt injection ({', '.join(guard_check.flags)})"
            )
            continue

        # Scrub any accidentally embedded credentials/PII before BigQuery storage
        title = sanitizer.sanitize(title).sanitized_code
        pattern = sanitizer.sanitize(pattern).sanitized_code
        guidance = sanitizer.sanitize(guidance).sanitized_code

        language = clean_row.get("language", "all") or "all"
        raw_cat = clean_row.get("category", "architecture").lower()
        if raw_cat == "bugs":
            raw_cat = "bug"
        raw_sev = clean_row.get("severity", "medium").lower()

        try:
            category = RuleCategory(raw_cat)
        except ValueError:
            errors.append(f"Row {line_num}: invalid category '{raw_cat}'")
            continue

        try:
            severity = RuleSeverity(raw_sev)
        except ValueError:
            errors.append(f"Row {line_num}: invalid severity '{raw_sev}'")
            continue

        tags = _parse_tags(clean_row.get("tags", ""))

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
            imported_rules.append(rule)
        except Exception as e:
            errors.append(f"Row {line_num} validation failed: {str(e)}")

    return RuleIngestResult(
        total_rows=total_rows,
        imported_count=len(imported_rules),
        rejected_count=len(errors),
        errors=errors,
        imported_rules=imported_rules,
    )
