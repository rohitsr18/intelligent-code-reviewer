import asyncio
import hashlib
import json
import logging
import random
import re
import threading
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import get_settings
from app.reviewer.fix_validator import FixValidator
from app.reviewer.model_registry import (
    DEFAULT_GEMINI_MODEL,
    VALID_STABLE_GEMINI_MODELS,
    LLMProvider,
    ModelSpec,
    check_model_availability,
    get_model_spec,
    is_valid_gemini_model,
)
from app.reviewer.models import (
    FindingCategory,
    FindingSeverity,
    GrowthTip,
    LLMReviewOutput,
    ReviewAnalysisResult,
    ReviewFinding,
)
from app.reviewer.noise_filter import NoiseFilter
from app.reviewer.prompts import SYSTEM_INSTRUCTION, build_review_prompt
from app.reviewer.providers import (
    invoke_anthropic_review,
    invoke_openai_review,
)

logger = logging.getLogger(__name__)
_PROMPT_SCHEMA_HASH = hashlib.sha256(SYSTEM_INSTRUCTION.encode("utf-8")).hexdigest()[:12]
_MODEL_UNAVAILABLE_TTL_SECONDS = 300.0
_PER_CALL_TIMEOUT_SECONDS = 60.0
_NON_RETRYABLE_STATUS_CODES = {400, 401, 403}

SEVERITY_ORDER = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 4,
}

# Backward-compatibility aliases (canonical registry lives in app.reviewer.model_registry)
SUPPORTED_GEMINI_35_PLUS_MODELS = VALID_STABLE_GEMINI_MODELS
is_gemini_35_plus = is_valid_gemini_model


def _strip_trailing_json_string(text: str) -> Optional[Tuple[int, int]]:
    """Finds the start index of a trailing JSON string literal in O(N) without regex ReDoS."""
    end = len(text) - 1
    while end >= 0 and text[end].isspace():
        end -= 1
    if end < 0 or text[end] != '"':
        return None
    i = end - 1
    while i >= 0:
        if text[i] == '"':
            bs = 0
            j = i - 1
            while j >= 0 and text[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2 == 0:
                return i, end
        i -= 1
    return None


def repair_truncated_json_with_status(raw: str) -> Tuple[str, bool]:
    """Repairs partially truncated JSON strings and reports whether recovery occurred."""
    if not raw or not isinstance(raw, str):
        return raw, False

    cleaned = raw.strip()

    # Strip opening markdown fence case-insensitively (never eat trailing backticks inside a string!)
    m_open = re.match(r"^```(?:json)?[ \t]*\r?\n?", cleaned, re.IGNORECASE)
    if m_open:
        cleaned = cleaned[m_open.end() :].strip()
        m_close = re.search(r"\r?\n```[ \t]*$", cleaned)
        if m_close:
            cleaned = cleaned[: m_close.start()].strip()
        elif cleaned.endswith("```") and cleaned.count('"') % 2 == 0:
            cleaned = cleaned[:-3].strip()

    # Fast path: already valid JSON
    try:
        json.loads(cleaned)
        return cleaned, False
    except Exception:
        pass

    repaired = cleaned

    # Step 1: Detect if cut off inside a string literal and strip incomplete escape sequences
    in_string = False
    escape = False
    for ch in repaired:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True

    if in_string:
        # Strip incomplete \uXXXX escape at tail before closing string
        repaired = re.sub(r"\\u[0-9a-fA-F]{0,3}$", "", repaired)
        # Count trailing backslashes so we don't produce an escaped closing quote '\"'
        bs_count = 0
        for ch in reversed(repaired):
            if ch == "\\":
                bs_count += 1
            else:
                break
        if bs_count % 2 == 1:
            repaired = repaired[:-1]
        repaired += '"'

    # Step 2: Repair trailing incomplete tokens (partial numbers, bool/null, dangling keys/colons/commas)
    repaired = re.sub(r"(\d)\.$", r"\1", repaired)
    repaired = re.sub(r"(\d)[eE][+-]?$", r"\1", repaired)
    # Remove trailing incomplete property value pair with partial bool/null/sign rather than inserting invalid null
    repaired = re.sub(
        r',?\s*"(?:\\.|[^"\\])*"\s*:\s*(?:tru|tr|t|fals|fal|fa|f|nul|nu|n|-)$',
        "",
        repaired,
    )
    # Handle trailing partial literals inside arrays
    repaired = re.sub(r"([\[,]\s*)(?:tru|tr|t|fals|fal|fa|f|nul|nu|n|-)$", r"\1null", repaired)

    for _ in range(12):
        trimmed = repaired.rstrip()
        if trimmed.endswith(","):
            repaired = trimmed[:-1]
        elif trimmed.endswith(":"):
            repaired = trimmed[:-1].rstrip()
            span = _strip_trailing_json_string(repaired)
            if span is not None:
                start_q = span[0] - 1
                while start_q >= 0 and repaired[start_q].isspace():
                    start_q -= 1
                if start_q >= 0 and repaired[start_q] == ",":
                    repaired = repaired[:start_q]
                else:
                    repaired = repaired[: span[0]]
        elif trimmed.endswith('"'):
            # Check whether this string is a dangling object key with no colon (O(N) backward scan)
            span = _strip_trailing_json_string(trimmed)
            if span is not None:
                prev = span[0] - 1
                while prev >= 0 and trimmed[prev].isspace():
                    prev -= 1
                if prev >= 0 and trimmed[prev] == "{":
                    repaired = trimmed[: prev + 1]
                elif prev >= 0 and trimmed[prev] == ",":
                    depth_obj = []
                    in_s = False
                    esc = False
                    for ch in trimmed[:prev]:
                        if in_s:
                            if esc:
                                esc = False
                            elif ch == "\\":
                                esc = True
                            elif ch == '"':
                                in_s = False
                        else:
                            if ch == '"':
                                in_s = True
                            elif ch in ("{", "["):
                                depth_obj.append(ch)
                            elif ch in ("}", "]") and depth_obj:
                                depth_obj.pop()
                    if depth_obj and depth_obj[-1] == "{":
                        repaired = trimmed[:prev]
                    else:
                        break
                else:
                    break
            else:
                break
        else:
            break

    # Step 3: Track open brackets on the adjusted string
    in_string = False
    escape = False
    stack = []
    for ch in repaired:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                stack.append(ch)
            elif (
                ch == "}" and stack and stack[-1] == "{" or ch == "]" and stack and stack[-1] == "["
            ):
                stack.pop()

    # Step 4: Close all remaining open brackets in reverse LIFO order
    while stack:
        opener = stack.pop()
        repaired = repaired.rstrip()
        repaired = repaired.removesuffix(",")
        repaired += "}" if opener == "{" else "]"

    try:
        json.loads(repaired)
        logger.warning(
            "Recovered partially truncated LLM JSON response; flagging is_truncated=True."
        )
        return repaired, True
    except Exception as e:
        logger.warning("Could not automatically repair truncated JSON: %s", e)
        return cleaned, False


def repair_truncated_json(raw: str) -> str:
    """Repairs partially truncated JSON strings resulting from LLM max_output_tokens limits."""
    repaired, _ = repair_truncated_json_with_status(raw)
    return repaired


def canonicalize_review_result(result: ReviewAnalysisResult) -> ReviewAnalysisResult:
    """Sorts, deduplicates, enforces hard score caps, and calibrates verdicts deterministically."""
    seen_findings = set()
    deduped_findings = []
    for f in result.findings:
        sig = (
            f.title.strip().lower(),
            f.line_start or 0,
            f.line_end or 0,
            str(f.category),
            str(f.severity),
            f.rule_id or "",
            (f.description or "")[:120].strip().lower(),
        )
        if sig not in seen_findings:
            seen_findings.add(sig)
            deduped_findings.append(f)

    deduped_findings.sort(
        key=lambda x: (
            SEVERITY_ORDER.get(x.severity, 5),
            x.line_start or 0,
            x.line_end or 0,
            x.title.strip().lower(),
        )
    )
    result.findings = deduped_findings

    seen_nits = set()
    deduped_nits = []
    for n in result.style_nits:
        nit_sig = (n.title.strip().lower(), n.line_start or 0, n.line_end or 0)
        if nit_sig not in seen_nits:
            seen_nits.add(nit_sig)
            deduped_nits.append(n)
    deduped_nits.sort(key=lambda x: (x.line_start or 0, x.title.strip().lower()))
    result.style_nits = deduped_nits

    # Clamp category_scores strictly into [0, 100]
    if result.category_scores:
        result.category_scores = {
            k: max(0, min(100, int(v))) for k, v in result.category_scores.items()
        }

    # Normalize verdict casing strictly
    if result.verdict:
        upper_v = result.verdict.strip().upper()
        result.verdict = (
            upper_v if upper_v in ("APPROVE", "COMMENT", "REQUEST_CHANGES") else "COMMENT"
        )

    has_medium_sec_or_bug = any(
        f.severity == FindingSeverity.MEDIUM
        and f.category in (FindingCategory.SECURITY, FindingCategory.BUG)
        for f in result.findings
    )

    # Enforce hard objective score ceilings programmatically (never trust LLM self-scoring)
    if result.critical_count > 0:
        result.overall_score = min(result.overall_score, 45)
        result.verdict = "REQUEST_CHANGES"
    elif result.high_count > 0:
        result.overall_score = min(result.overall_score, 70)
        result.verdict = "REQUEST_CHANGES"
    elif result.is_fallback:
        result.overall_score = min(result.overall_score, 75)
        if not result.verdict or result.verdict == "APPROVE":
            result.verdict = "COMMENT"
        if not result.verdict_rationale:
            result.verdict_rationale = (
                "AI review service unavailable; fallback heuristic review cannot grant APPROVE."
            )
    elif result.is_truncated:
        result.overall_score = min(result.overall_score, 75)
        if not result.verdict or result.verdict == "APPROVE":
            result.verdict = "COMMENT"
        if not result.verdict_rationale:
            result.verdict_rationale = (
                "Upstream review output was truncated and partially recovered; "
                "approval withheld until full review completes."
            )
    elif has_medium_sec_or_bug:
        result.overall_score = min(result.overall_score, 84)
        if not result.verdict or result.verdict == "APPROVE":
            result.verdict = "COMMENT"
    elif not result.verdict:
        result.verdict = "COMMENT" if len(result.findings) > 0 else "APPROVE"

    if not result.verdict_rationale:
        if result.verdict == "REQUEST_CHANGES":
            if result.critical_count > 0 or result.high_count > 0:
                result.verdict_rationale = (
                    f"Action required: {result.critical_count} critical and {result.high_count} "
                    "high-priority issues must be resolved before merging."
                )
            else:
                result.verdict_rationale = f"Changes requested based on {len(result.findings)} finding(s) requiring review."
        elif result.verdict == "COMMENT":
            result.verdict_rationale = (
                f"Code is functional with {len(result.findings)} non-blocking suggestions "
                "for optimization and maintainability."
            )
        else:
            result.verdict_rationale = (
                "Code meets engineering quality standards and is ready for production merge."
            )

    if not result.effort_estimate:
        if result.critical_count > 0:
            result.effort_estimate = "1 - 2 hours"
        elif result.high_count > 0:
            result.effort_estimate = "30 - 45 minutes"
        elif len(result.findings) > 0:
            result.effort_estimate = "15 minutes"
        else:
            result.effort_estimate = "0 minutes"

    if not result.key_risks and result.findings:
        result.key_risks = [
            f.title
            for f in result.findings
            if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
        ][:3]

    if not result.quick_wins:
        candidates = [
            f.title
            for f in result.findings
            if f.severity in (FindingSeverity.LOW, FindingSeverity.MEDIUM)
        ]
        if not candidates and result.growth_tips:
            candidates = [t.topic for t in result.growth_tips]
        result.quick_wins = candidates[:3]

    return result


class ReviewDeterministicCache:
    """Thread-safe in-memory content-addressable cache ensuring deterministic review output."""

    def __init__(self, capacity: int = 512):
        self.capacity = max(1, capacity)
        self._cache: "OrderedDict[str, ReviewAnalysisResult]" = OrderedDict()
        self._owners: Dict[str, Optional[str]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def compute_key(
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        seed: Optional[int] = None,
        max_output_tokens: Optional[int] = None,
        thinking_budget: Optional[int] = None,
        owner_id: Optional[str] = None,
    ) -> str:
        payload = [
            _PROMPT_SCHEMA_HASH,
            owner_id or "",
            (language or "").strip().lower(),
            filename or "",
            context or "",
            sorted(rules or []),
            (min_severity or "low").strip().lower(),
            model or "",
            temperature,
            seed,
            max_output_tokens,
            thinking_budget,
            code,
        ]
        canonical = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def get(self, key: str) -> Optional[ReviewAnalysisResult]:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key].model_copy(deep=True)
            return None

    def put(self, key: str, value: ReviewAnalysisResult, owner_id: Optional[str] = None) -> None:
        if value.is_fallback or value.is_truncated:
            return
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
            self._cache[key] = value.model_copy(deep=True)
            self._owners[key] = owner_id
            while len(self._cache) > self.capacity:
                evicted_key, _ = self._cache.popitem(last=False)
                self._owners.pop(evicted_key, None)

    def invalidate_user(self, owner_id: str) -> int:
        """Removes only cache entries belonging to `owner_id` (preserves other tenants)."""
        if not owner_id:
            return 0
        with self._lock:
            to_drop = [k for k, own in self._owners.items() if own == owner_id]
            for k in to_drop:
                self._cache.pop(k, None)
                self._owners.pop(k, None)
            return len(to_drop)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self._owners.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


_global_review_cache = ReviewDeterministicCache(capacity=get_settings().review_cache_capacity)


def get_review_cache() -> ReviewDeterministicCache:
    with _global_review_cache._lock:
        _global_review_cache.capacity = max(1, get_settings().review_cache_capacity)
        while len(_global_review_cache._cache) > _global_review_cache.capacity:
            _global_review_cache._cache.popitem(last=False)
    return _global_review_cache


class BaseReviewEngine(ABC):
    @abstractmethod
    async def analyze(
        self,
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        model: Optional[str] = None,
    ) -> ReviewAnalysisResult:
        pass


class MockReviewEngine(BaseReviewEngine):
    """Deterministic reviewer for local development, CI tests, and offline runs."""

    async def analyze(
        self,
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        model: Optional[str] = None,
    ) -> ReviewAnalysisResult:
        start_time = time.time()
        findings: List[ReviewFinding] = []
        growth_tips: List[GrowthTip] = []
        scores = {
            "bugs": 95,
            "architecture": 90,
            "security": 95,
            "performance": 90,
            "maintainability": 90,
        }

        lines = code.splitlines()
        code_line_no = 0
        # Heuristic checks for test verification & offline review (skip PromptGuard boundary tags, removed lines & comments)
        for raw_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("<untrusted_source_code", "</untrusted_source_code")):
                continue
            code_line_no += 1
            if (
                not stripped
                or stripped.startswith(("#", "//"))
                or (stripped.startswith("-") and not stripped.startswith("---"))
            ):
                continue

            code_stripped = (
                stripped[1:].strip()
                if (
                    stripped.startswith("+")
                    and not stripped.startswith(("+++ b/", "+++ /dev/null"))
                )
                else stripped
            )

            # Security: direct eval() or exec() (avoid matching method calls like model.eval())
            if re.search(r"(?<![.\w])(?:eval|exec)\s*\(", code_stripped):
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        title="Dynamic Code Execution Detected",
                        description="Direct use of eval() or exec() can allow arbitrary code injection from untrusted input.",
                        line_start=code_line_no,
                        line_end=code_line_no,
                        suggested_fix="# Replace eval with a safe parser or lookup mapping\nimport ast\nsafe_val = ast.literal_eval(payload)",
                        rule_id="SEC-001",
                        impact="Allows arbitrary remote code execution within host process; potential system takeover or sensitive data exfiltration.",
                        fix_explanation="ast.literal_eval safely parses Python literals without evaluating or executing arbitrary expressions.",
                    )
                )
                scores["security"] = max(20, scores["security"] - 40)

            # Security: raw SQL concatenation
            upper_line = code_stripped.upper()
            if any(
                sql in upper_line for sql in ("SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM ")
            ) and (
                " % " in code_stripped
                or " + " in code_stripped
                or 'f"' in code_stripped
                or "f'" in code_stripped
            ):
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        title="Potential SQL Injection",
                        description="String formatting or concatenation used in SQL statement instead of parameterized queries.",
                        line_start=code_line_no,
                        line_end=code_line_no,
                        suggested_fix="# Use parameterized queries with query placeholders (?)\ncursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
                        rule_id="SEC-002",
                        impact="Direct SQL injection vulnerability allows unauthenticated attackers to read, modify, or drop backend database tables.",
                        fix_explanation="Parameterized queries separate SQL syntax parsing from parameter data, preventing malicious SQL control tokens from executing.",
                    )
                )
                scores["security"] = max(30, scores["security"] - 35)

            # Bugs: silent except Exception (incl. `as e`) / bare except with pass or ellipsis
            if re.match(r"^except(?:\s+Exception(?:\s+as\s+\w+)?)?\s*:$", code_stripped):
                next_non_empty = ""
                for nxt in lines[raw_idx:]:
                    ns = nxt.strip()
                    if ns.startswith("</untrusted_source_code"):
                        break
                    if ns.startswith("+") and not ns.startswith(("+++ b/", "+++ /dev/null")):
                        ns = ns[1:].strip()
                    if ns and not ns.startswith("#"):
                        next_non_empty = ns
                        break
                if next_non_empty in ("pass", "...") or not next_non_empty:
                    findings.append(
                        ReviewFinding(
                            category=FindingCategory.BUG,
                            severity=FindingSeverity.HIGH,
                            title="Silent Exception Swallowing",
                            description="Catching generic Exception without logging or re-raising hides critical errors and causes silent corruption.",
                            line_start=code_line_no,
                            line_end=code_line_no,
                            suggested_fix="except SpecificError as e:\n    logger.error('Operation failed', exc_info=e)\n    raise",
                            rule_id="BUG-001",
                            impact="Masks unexpected crashes, operational outages, and bugs; creates corrupted state downstream with zero diagnostic trail.",
                            fix_explanation="Explicitly capture the anticipated error class and log full stack trace with exc_info=True or re-raise.",
                        )
                    )
                    scores["bugs"] = max(40, scores["bugs"] - 25)

            # Performance: range(len())
            if "for i in range(len(" in code_stripped:
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.PERFORMANCE,
                        severity=FindingSeverity.LOW,
                        title="Unidiomatic Loop Indexing",
                        description="Iterating over range(len(collection)) is slower and less readable than enumerate().",
                        line_start=code_line_no,
                        line_end=code_line_no,
                        suggested_fix="for i, item in enumerate(collection):",
                        rule_id="PERF-001",
                        impact="Repeated indexing overhead incurs extra lookup cost and degrades maintainability.",
                        fix_explanation="enumerate() produces index and element pairs in a single idiomatic iterator pass.",
                    )
                )
                scores["performance"] = max(50, scores["performance"] - 10)

        # Standard growth tips based on language
        if language.lower() in ("python", "py"):
            growth_tips.append(
                GrowthTip(
                    topic="Type Annotations",
                    advice="Add comprehensive type hints and run mypy to catch boundary bugs at build time.",
                    learning_resource="https://docs.python.org/3/library/typing.html",
                )
            )
        elif language.lower() in ("javascript", "typescript", "js", "ts"):
            growth_tips.append(
                GrowthTip(
                    topic="Strict Null Checks",
                    advice="Enable strictNullChecks in tsconfig.json to prevent undefined runtime crashes.",
                    learning_resource="https://www.typescriptlang.org/tsconfig#strictNullChecks",
                )
            )

        # Validate syntax of suggested fixes (FixValidator dispatches by language)
        validator = FixValidator()
        findings = validator.validate_and_sanitize_findings(findings, language)

        latency_ms = (time.time() - start_time) * 1000

        pre_filter = ReviewAnalysisResult(
            overall_score=100,
            summary="Pending filtering",
            category_scores=scores,
            findings=findings,
            growth_tips=growth_tips,
            model_used=model or "mock-engine",
            evaluation_latency_ms=round(latency_ms, 2),
        )
        noise_filter = NoiseFilter()
        result = noise_filter.filter_and_consolidate(pre_filter, min_severity=min_severity)

        # Compute score/verdict/risks AFTER NoiseFilter so filtered-out findings don't depress scores
        if not result.findings:
            result.summary = "Code looks clean, well-structured, and meets engineering standards."
            result.overall_score = 95
            result.verdict = "APPROVE"
            result.verdict_rationale = "Code adheres to best practices with zero blocking issues."
            result.quick_wins = []
            result.key_risks = []
            result.effort_estimate = "0 minutes"
        else:
            result.overall_score = max(30, int(sum(scores.values()) / len(scores)))
            result.summary = (
                f"Identified {len(result.findings)} potential areas for improvement, "
                "including security or correctness concerns."
            )
            result.verdict = (
                None  # canonicalize_review_result assigns authoritative verdict/caps/rationale
            )
            result.key_risks = [
                f.title
                for f in result.findings
                if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
            ]
            result.quick_wins = [
                f.title
                for f in result.findings
                if f.severity in (FindingSeverity.LOW, FindingSeverity.MEDIUM)
            ]

        return canonicalize_review_result(result)


class GeminiReviewEngine(BaseReviewEngine):
    """Production Vertex AI / Gemini review engine with deterministic caching and output canonicalization."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._client: Any = None
        self._http_transport: Any = None
        self.cache = _global_review_cache
        self._discovered_working_model: Optional[str] = None
        self._unavailable_models: Dict[str, float] = {}

    def _is_model_unavailable(self, model: str) -> bool:
        expiry = self._unavailable_models.get(model)
        if expiry is None:
            return False
        if time.monotonic() >= expiry:
            self._unavailable_models.pop(model, None)
            return False
        return True

    def _get_client(self):
        if self._client is None:
            try:
                from google import genai

                raw_setting_key = self.settings.gemini_api_key
                api_key: Optional[str] = (
                    raw_setting_key.get_secret_value()
                    if raw_setting_key is not None and not isinstance(raw_setting_key, str)
                    else raw_setting_key
                )
                if api_key:
                    logger.info("Initializing Google GenAI Client with direct GEMINI_API_KEY")
                    self._client = genai.Client(api_key=api_key)
                else:
                    logger.info("Initializing Google GenAI Client with Vertex AI backend")
                    self._client = genai.Client(
                        vertexai=True,
                        project=self.settings.gcp_project_id,
                        location=self.settings.gcp_location,
                    )
            except Exception as e:
                logger.warning(
                    "Could not initialize Google GenAI Client (%s); falling back to mock engine.",
                    type(e).__name__,
                )
                self._client = None
        return self._client

    async def _generate_content_async(self, client, model: str, contents: str, config):
        """Invoke content generation asynchronously with explicit timeout protection."""
        if (
            hasattr(client, "aio")
            and hasattr(client.aio, "models")
            and hasattr(client.aio.models, "generate_content")
        ):
            import inspect

            if inspect.iscoroutinefunction(client.aio.models.generate_content):
                return await asyncio.wait_for(
                    client.aio.models.generate_content(
                        model=model,
                        contents=contents,
                        config=config,
                    ),
                    timeout=_PER_CALL_TIMEOUT_SECONDS,
                )
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(
            loop.run_in_executor(
                None,
                lambda: client.models.generate_content(
                    model=model,
                    contents=contents,
                    config=config,
                ),
            ),
            timeout=_PER_CALL_TIMEOUT_SECONDS,
        )

    async def _analyze_external_provider(
        self,
        spec: ModelSpec,
        *,
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
    ) -> ReviewAnalysisResult:
        """Executes a fail-closed review against OpenAI GPT or Anthropic Claude."""
        available, reason = check_model_availability(spec, self.settings)
        if not available:
            raise RuntimeError(reason or f"Model '{spec.id}' is not available")

        effort = (
            self.settings.openai_reasoning_effort if spec.provider == LLMProvider.OPENAI else None
        )
        max_out = (
            min(max(self.settings.gemini_max_output_tokens, 8192), spec.max_output_tokens)
            if spec.provider == LLMProvider.OPENAI
            else min(max(self.settings.anthropic_max_tokens, 8192), spec.max_output_tokens)
        )

        cache_key = None
        if self.settings.review_cache_enabled:
            cache_key = self.cache.compute_key(
                code=code,
                language=language,
                filename=filename,
                context=context,
                rules=rules,
                min_severity=min_severity,
                model=f"{spec.provider.value}:{spec.id}",
                temperature=None,
                seed=None,
                max_output_tokens=max_out,
                thinking_budget=None if effort is None else hash(effort) % 100_000,
            )
            cached_res = self.cache.get(cache_key)
            if cached_res is not None:
                logger.info(
                    "Serving cached review for provider=%s model=%s", spec.provider.value, spec.id
                )
                return cached_res

        prompt = build_review_prompt(code, language, filename, context, rules)
        start_time = time.time()

        if spec.provider == LLMProvider.OPENAI:
            assert self.settings.openai_api_key is not None
            raw_text = await invoke_openai_review(
                api_key=self.settings.openai_api_key.get_secret_value(),
                model=spec.id,
                system_instruction=SYSTEM_INSTRUCTION,
                prompt=prompt,
                max_output_tokens=max_out,
                reasoning_effort=effort or "high",
                transport=self._http_transport,
            )
        else:
            assert self.settings.anthropic_api_key is not None
            raw_text = await invoke_anthropic_review(
                api_key=self.settings.anthropic_api_key.get_secret_value(),
                model=spec.id,
                system_instruction=SYSTEM_INSTRUCTION,
                prompt=prompt,
                max_tokens=max_out,
                use_adaptive_thinking=spec.supports_reasoning,
                transport=self._http_transport,
            )

        latency_ms = (time.time() - start_time) * 1000
        repaired_text, was_truncated = repair_truncated_json_with_status(raw_text)
        llm_out = LLMReviewOutput.model_validate_json(repaired_text)

        result = ReviewAnalysisResult(
            overall_score=llm_out.overall_score,
            summary=llm_out.summary,
            verdict=llm_out.verdict.value if llm_out.verdict else None,
            verdict_rationale=llm_out.verdict_rationale,
            category_scores=llm_out.category_scores.model_dump(),
            findings=llm_out.findings,
            style_nits=[],
            growth_tips=llm_out.growth_tips,
            quick_wins=llm_out.quick_wins,
            key_risks=llm_out.key_risks,
            effort_estimate=llm_out.effort_estimate,
            model_used=spec.id,
            evaluation_latency_ms=round(latency_ms, 2),
            is_truncated=was_truncated,
            is_fallback=False,
            truncation_warning=(
                "Upstream model response reached the output token limit and was "
                "partially recovered; review findings may be incomplete."
                if was_truncated
                else None
            ),
        )

        validator = FixValidator()
        result.findings = validator.validate_and_sanitize_findings(result.findings, language)
        result = NoiseFilter().filter_and_consolidate(result, min_severity=min_severity)
        result = canonicalize_review_result(result)

        if self.settings.review_cache_enabled and cache_key and not result.is_truncated:
            self.cache.put(cache_key, result)

        return result

    async def analyze(
        self,
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        model: Optional[str] = None,
    ) -> ReviewAnalysisResult:
        requested_model_raw = model or self.settings.gemini_model or DEFAULT_GEMINI_MODEL
        if model is not None:
            requested_spec = get_model_spec(model)
            if requested_spec is None:
                raise ValueError(f"Unsupported model '{model}'")
            if requested_spec.provider in (LLMProvider.OPENAI, LLMProvider.ANTHROPIC):
                return await self._analyze_external_provider(
                    requested_spec,
                    code=code,
                    language=language,
                    filename=filename,
                    context=context,
                    rules=rules,
                    min_severity=min_severity,
                )
            effective_gemini_model = requested_spec.id
        else:
            effective_gemini_model = requested_model_raw

        # Deterministic cache check: guarantees identical inputs yield identical findings & scores
        cache_key = None
        if self.settings.review_cache_enabled:
            cache_key = self.cache.compute_key(
                code=code,
                language=language,
                filename=filename,
                context=context,
                rules=rules,
                min_severity=min_severity,
                model=effective_gemini_model,
                temperature=self.settings.gemini_temperature,
                seed=self.settings.gemini_seed,
                max_output_tokens=self.settings.gemini_max_output_tokens,
                thinking_budget=self.settings.gemini_thinking_budget,
            )
            cached_res = self.cache.get(cache_key)
            if cached_res is not None:
                logger.info("Serving deterministic cached review for key %s", cache_key[:12])
                return cached_res

        client = self._get_client()
        if client is None:
            # Never poison deterministic cache with fallback mock output!
            fallback = MockReviewEngine()
            fallback_res = await fallback.analyze(
                code, language, filename, context, rules, min_severity=min_severity
            )
            fallback_res.is_fallback = True
            fallback_res.summary = "[Fallback Review] Upstream AI client unavailable; deterministic local heuristic review generated."
            return canonicalize_review_result(fallback_res)

        prompt = build_review_prompt(code, language, filename, context, rules)
        start_time = time.time()

        try:
            from google.genai import types
        except Exception as e:
            logger.error("google-genai types import failed: %s", type(e).__name__)
            fallback = MockReviewEngine()
            res = await fallback.analyze(
                code, language, filename, context, rules, min_severity=min_severity
            )
            res.is_fallback = True
            res.summary = "[Fallback Review] AI SDK unavailable; deterministic local heuristic review generated."
            return canonicalize_review_result(res)

        primary_model = effective_gemini_model or DEFAULT_GEMINI_MODEL
        if not is_valid_gemini_model(primary_model):
            logger.warning(
                "Configured model '%s' is not a recognized stable release. Defaulting to %s.",
                primary_model,
                DEFAULT_GEMINI_MODEL,
            )
            primary_model = DEFAULT_GEMINI_MODEL

        # Always prefer primary_model whenever healthy/TTL-expired to avoid permanent downgrade
        candidate_models = []
        if not self._is_model_unavailable(primary_model):
            candidate_models.append(primary_model)
        if (
            model is None
            and self._discovered_working_model
            and self._discovered_working_model not in candidate_models
            and not self._is_model_unavailable(self._discovered_working_model)
        ):
            candidate_models.append(self._discovered_working_model)

        for fallback_model in VALID_STABLE_GEMINI_MODELS:
            if fallback_model not in candidate_models and not self._is_model_unavailable(
                fallback_model
            ):
                candidate_models.append(fallback_model)

        if not candidate_models:
            self._unavailable_models.clear()
            candidate_models = [primary_model] + [
                m for m in VALID_STABLE_GEMINI_MODELS if m != primary_model
            ]

        last_exception = None

        for model_to_try in candidate_models:
            max_retries = 2
            model_not_found = False
            use_thinking = True
            thinking_fallback_used = False
            attempt = 0

            while attempt < max_retries:
                try:
                    base_max_tokens = max(self.settings.gemini_max_output_tokens, 8192)
                    current_max_tokens = min(base_max_tokens * (attempt + 1), 65536)

                    config_kwargs: Dict[str, Any] = {
                        "system_instruction": SYSTEM_INSTRUCTION,
                        "response_mime_type": "application/json",
                        "response_schema": LLMReviewOutput,
                        "temperature": self.settings.gemini_temperature,
                        "max_output_tokens": current_max_tokens,
                    }
                    if self.settings.gemini_seed is not None:
                        config_kwargs["seed"] = self.settings.gemini_seed

                    thinking_enabled = False
                    if (
                        use_thinking
                        and self.settings.gemini_thinking_budget is not None
                        and hasattr(types, "ThinkingConfig")
                    ):
                        try:
                            config_kwargs["thinking_config"] = types.ThinkingConfig(
                                thinking_budget=self.settings.gemini_thinking_budget
                            )
                            thinking_enabled = True
                        except Exception as tc_err:
                            logger.debug(
                                "Could not initialize ThinkingConfig: %s", type(tc_err).__name__
                            )

                    current_prompt = prompt
                    if attempt > 0:
                        current_prompt += "\n\nImportant: Keep your JSON response strictly valid and concise. Limit suggested_fix snippets to essential lines."

                    response = await self._generate_content_async(
                        client=client,
                        model=model_to_try,
                        contents=current_prompt,
                        config=types.GenerateContentConfig(**config_kwargs),
                    )
                    latency_ms = (time.time() - start_time) * 1000

                    raw_text = response.text or ""
                    repaired_text, was_truncated = repair_truncated_json_with_status(raw_text)
                    llm_out = LLMReviewOutput.model_validate_json(repaired_text)

                    # Construct ReviewAnalysisResult strictly server-side (zero LLM control over internal flags/style_nits)
                    result = ReviewAnalysisResult(
                        overall_score=llm_out.overall_score,
                        summary=llm_out.summary,
                        verdict=llm_out.verdict.value if llm_out.verdict else None,
                        verdict_rationale=llm_out.verdict_rationale,
                        category_scores=llm_out.category_scores.model_dump(),
                        findings=llm_out.findings,
                        style_nits=[],
                        growth_tips=llm_out.growth_tips,
                        quick_wins=llm_out.quick_wins,
                        key_risks=llm_out.key_risks,
                        effort_estimate=llm_out.effort_estimate,
                        model_used=model_to_try,
                        evaluation_latency_ms=round(latency_ms, 2),
                        is_truncated=was_truncated,
                        is_fallback=False,
                        truncation_warning=(
                            "Upstream model response reached the output token limit and was "
                            "partially recovered; review findings may be incomplete."
                            if was_truncated
                            else None
                        ),
                    )

                    self._discovered_working_model = model_to_try

                    validator = FixValidator()
                    result.findings = validator.validate_and_sanitize_findings(
                        result.findings, language
                    )

                    noise_filter = NoiseFilter()
                    result = noise_filter.filter_and_consolidate(result, min_severity=min_severity)
                    result = canonicalize_review_result(result)

                    if (
                        self.settings.review_cache_enabled
                        and cache_key
                        and not result.is_truncated
                        and model_to_try == primary_model
                    ):
                        self.cache.put(cache_key, result)

                    return result

                except Exception as e:
                    last_exception = e
                    err_msg = str(e).lower()
                    status_code = getattr(e, "code", None) or getattr(e, "status_code", None)

                    if (
                        thinking_enabled
                        and "thinking" in err_msg
                        and use_thinking
                        and not thinking_fallback_used
                    ):
                        logger.warning(
                            "Model %s does not support thinking_config; retrying cleanly without it.",
                            model_to_try,
                        )
                        use_thinking = False
                        thinking_fallback_used = True
                        continue

                    if status_code == 404 or (
                        "404" in err_msg
                        and (
                            "not_found" in err_msg
                            or "was not found" in err_msg
                            or "not found" in err_msg
                        )
                    ):
                        logger.warning(
                            "Model %s returned 404; marking temporarily unavailable.", model_to_try
                        )
                        model_not_found = True
                        self._unavailable_models[model_to_try] = (
                            time.monotonic() + _MODEL_UNAVAILABLE_TTL_SECONDS
                        )
                        if self._discovered_working_model == model_to_try:
                            self._discovered_working_model = None
                        break

                    try:
                        from google.auth.exceptions import DefaultCredentialsError

                        is_cred_err = isinstance(e, DefaultCredentialsError)
                    except ImportError:
                        is_cred_err = False

                    if (
                        is_cred_err
                        or "credentials were not found" in err_msg
                        or "default credentials" in err_msg
                    ):
                        logger.info(
                            "ADC credentials not configured; falling back to local heuristic engine."
                        )
                        fallback = MockReviewEngine()
                        fallback_res = await fallback.analyze(
                            code, language, filename, context, rules, min_severity=min_severity
                        )
                        fallback_res.is_fallback = True
                        fallback_res.summary = (
                            "[Fallback Review] Upstream AI credentials unavailable; "
                            "deterministic local heuristic review generated."
                        )
                        return canonicalize_review_result(fallback_res)

                    if status_code in _NON_RETRYABLE_STATUS_CODES:
                        logger.warning(
                            "Non-retryable upstream status %s on %s; aborting retries.",
                            status_code,
                            model_to_try,
                        )
                        break

                    attempt += 1
                    logger.warning(
                        "Gemini attempt %d with %s failed (%s)",
                        attempt,
                        model_to_try,
                        type(e).__name__,
                    )
                    if attempt < max_retries:
                        backoff = (0.5 * (2 ** (attempt - 1))) + random.uniform(0.0, 0.25)
                        await asyncio.sleep(backoff)

            if not model_not_found and last_exception:
                last_status = getattr(last_exception, "code", None) or getattr(
                    last_exception, "status_code", None
                )
                if last_status in _NON_RETRYABLE_STATUS_CODES:
                    break
                err_str = str(last_exception).lower()
                is_timeout = isinstance(last_exception, (asyncio.TimeoutError, TimeoutError))
                if is_timeout or any(
                    tok in err_str
                    for tok in (
                        "json",
                        "eof",
                        "validation error",
                        "429",
                        "500",
                        "502",
                        "503",
                        "504",
                        "internal",
                        "deadline",
                        "connection",
                        "resourceexhausted",
                        "unavailable",
                        "timeout",
                    )
                ):
                    logger.warning(
                        "Model %s failed transiently/truncation; trying next candidate model.",
                        model_to_try,
                    )
                    continue
                break

        logger.error(
            "Gemini analysis failed across candidates (%s)",
            type(last_exception).__name__ if last_exception else "unknown",
        )
        # Never leak raw internal exception details or poison the deterministic cache!
        fallback = MockReviewEngine()
        res = await fallback.analyze(
            code, language, filename, context, rules, min_severity=min_severity
        )
        res.is_fallback = True
        res.summary = (
            "[Fallback Review] Upstream AI review service is temporarily unavailable; "
            "deterministic local heuristic review generated."
        )
        return canonicalize_review_result(res)


_engine_instance: Optional[BaseReviewEngine] = None


def get_review_engine() -> BaseReviewEngine:
    global _engine_instance
    if _engine_instance is None:
        settings = get_settings()
        if settings.environment.strip().lower() in ("test", "testing"):
            _engine_instance = MockReviewEngine()
        else:
            _engine_instance = GeminiReviewEngine()
    return _engine_instance
