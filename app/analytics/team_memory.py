"""Persistent Team Memory & Postmortem Rule Extractor.

Converts past incident notes / postmortems and dismissed PR replies into sanitized,
prompt-guard-verified HistoricalRules so the reviewer learns codebase-specific failure modes.
"""

import re
import uuid
from typing import List, Optional

from app.analytics.models import HistoricalRule, RuleCategory, RuleSeverity
from app.security.prompt_guard import PromptGuard
from app.security.sanitizer import get_cached_sanitizer

_RULE_ID_CLEAN_RE = re.compile(r"[^A-Z0-9._-]+")


def _infer_category_and_pattern(note: str) -> tuple:
    low = note.lower()
    if any(
        k in low for k in ("auth", "iap", "jwt", "token", "secret", "csrf", "sql", "ssrf", "rbac")
    ):
        return (
            RuleCategory.SECURITY,
            RuleSeverity.HIGH,
            "Authentication, authorization, or input validation omission",
        )
    if any(
        k in low for k in ("timeout", "retry", "deadlock", "latency", "memory leak", "oom", "pool")
    ):
        return (
            RuleCategory.PERFORMANCE,
            RuleSeverity.HIGH,
            "Missing timeout, unbounded retry, or resource exhaustion on downstream call",
        )
    if any(k in low for k in ("migration", "drop column", "schema", "backward", "contract")):
        return (
            RuleCategory.ARCHITECTURE,
            RuleSeverity.HIGH,
            "Breaking schema/contract change without backward-compatible rollout",
        )
    return (
        RuleCategory.BUG,
        RuleSeverity.MEDIUM,
        "Recurring defect pattern captured from team postmortem",
    )


def _safe_rule_id(prefix: str, requested: Optional[str]) -> str:
    if requested:
        cleaned = _RULE_ID_CLEAN_RE.sub("-", requested.strip().upper()).strip("-")[:60]
        if len(cleaned) >= 2 and cleaned[0].isalnum():
            return cleaned
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


def _sanitize_and_guard_text(raw: str, field_name: str) -> str:
    guard_res = PromptGuard().inspect_and_wrap(code=raw, language="text")
    if guard_res.risk_score >= 0.7:
        raise ValueError(
            f"{field_name} rejected by PromptGuard (risk_score={guard_res.risk_score}, flags={guard_res.flags})."
        )
    return get_cached_sanitizer().sanitize(raw).sanitized_code.strip()


def build_postmortem_rule(
    incident_note: str,
    *,
    created_by: str,
    language: str = "all",
    title: Optional[str] = None,
    category: Optional[RuleCategory] = None,
    severity: Optional[RuleSeverity] = None,
    rule_id: Optional[str] = None,
    target_service: Optional[str] = None,
) -> HistoricalRule:
    safe_note = _sanitize_and_guard_text(incident_note, "incident_note")
    if not safe_note:
        raise ValueError("incident_note must be non-empty.")

    inferred_cat, inferred_sev, inferred_pat = _infer_category_and_pattern(safe_note)
    eff_cat = category or inferred_cat
    eff_sev = severity or inferred_sev
    safe_title = (
        (get_cached_sanitizer().sanitize_metadata(title) or title.strip())[:120]
        if title and title.strip()
        else f"Postmortem Lesson: {safe_note[:80]}"
    )
    tags: List[str] = ["team-memory", "postmortem"]
    if target_service:
        svc_tag = re.sub(r"[^a-z0-9_-]", "", target_service.lower())[:40]
        if svc_tag:
            tags.append(svc_tag)

    return HistoricalRule(
        rule_id=_safe_rule_id("PM", rule_id),
        title=safe_title,
        language=(language or "all").strip().lower(),
        category=eff_cat,
        severity=eff_sev,
        pattern_or_anti_pattern=inferred_pat,
        guidance=safe_note[:1000],
        tags=tags,
        created_by=get_cached_sanitizer().sanitize_metadata(created_by) or "team-policy",
    )


def build_dismissed_reply_rule(
    original_comment: str,
    rationale: str,
    *,
    created_by: str,
    language: str = "all",
    rule_id: Optional[str] = None,
) -> HistoricalRule:
    safe_comment = _sanitize_and_guard_text(original_comment, "original_comment")
    safe_rationale = _sanitize_and_guard_text(rationale, "rationale")
    if not safe_comment or not safe_rationale:
        raise ValueError("Both original_comment and rationale are required.")

    return HistoricalRule(
        rule_id=_safe_rule_id("MEM", rule_id),
        title=f"Repo Convention: {safe_comment[:80]}",
        language=(language or "all").strip().lower(),
        category=RuleCategory.STYLE,
        severity=RuleSeverity.INFO,
        pattern_or_anti_pattern=f"Avoid repeating dismissed comment: {safe_comment[:300]}",
        guidance=f"Dismissed by reviewer — {safe_rationale[:700]}",
        tags=["team-memory", "dismissed-pr-reply", "repo-suppression"],
        created_by=get_cached_sanitizer().sanitize_metadata(created_by) or "team-policy",
    )
