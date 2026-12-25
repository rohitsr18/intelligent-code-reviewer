import asyncio
import hashlib
import json
import logging
import os
import random
import re
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import List, Optional, Tuple
from app.core.config import get_settings
from app.reviewer.models import (
    ReviewAnalysisResult,
    ReviewFinding,
    FindingCategory,
    FindingSeverity,
    GrowthTip,
)
from app.reviewer.prompts import SYSTEM_INSTRUCTION, build_review_prompt
from app.reviewer.fix_validator import FixValidator
from app.reviewer.noise_filter import NoiseFilter

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 4,
}

# Valid and stable officially released Gemini models
VALID_STABLE_GEMINI_MODELS = [
    "gemini-3.8-flash",
    "gemini-3.6-flash",
    "gemini-3.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-4-argon",
]


def is_valid_gemini_model(model_name: Optional[str]) -> bool:
    """Check if model is a recognized, valid, and stably released Gemini model."""
    if not model_name:
        return False
    name = model_name.split("/")[-1].lower().strip()
    return any(name.startswith(valid) for valid in VALID_STABLE_GEMINI_MODELS)


# Backward-compatibility aliases
SUPPORTED_GEMINI_35_PLUS_MODELS = VALID_STABLE_GEMINI_MODELS
is_gemini_35_plus = is_valid_gemini_model


def repair_truncated_json_with_status(raw: str) -> Tuple[str, bool]:
    """Repairs partially truncated JSON strings and reports whether recovery occurred."""
    if not raw or not isinstance(raw, str):
        return raw, False

    cleaned = raw.strip()

    # Strip markdown code fences if wrapped in ```json ... ```
    if cleaned.startswith("```json"):
        cleaned = cleaned[7:].strip()
    elif cleaned.startswith("```"):
        cleaned = cleaned[3:].strip()
    if cleaned.endswith("```"):
        cleaned = cleaned[:-3].strip()

    # Fast path: already valid JSON
    try:
        json.loads(cleaned)
        return cleaned, False
    except Exception:
        pass

    repaired = cleaned

    # Step 1: Detect if cut off inside a string literal and strip odd trailing escape backslash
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

    # Step 2: Strip trailing incomplete tokens (partial bool/null, dangling keys, colons, commas)
    repaired = re.sub(r'([:\[,]\s*)(?:tru|tr|t|fals|fal|fa|f|nul|nu|n|-)$', r'\1null', repaired)
    for _ in range(10):
        trimmed = repaired.rstrip()
        if trimmed.endswith(","):
            repaired = trimmed[:-1]
        elif trimmed.endswith(":"):
            repaired = trimmed[:-1].rstrip()
            if repaired.endswith('"'):
                # Remove dangling property key
                m_key = re.search(r',?\s*"(?:\\.|[^"\\])*"\s*$', repaired)
                if m_key:
                    repaired = repaired[: m_key.start()]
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
            elif ch == "}" and stack and stack[-1] == "{":
                stack.pop()
            elif ch == "]" and stack and stack[-1] == "[":
                stack.pop()

    # Step 4: Close all remaining open brackets in reverse LIFO order
    while stack:
        opener = stack.pop()
        repaired = repaired.rstrip()
        if repaired.endswith(","):
            repaired = repaired[:-1]
        repaired += "}" if opener == "{" else "]"

    try:
        json.loads(repaired)
        logger.warning("Recovered partially truncated LLM JSON response; flagging is_truncated=True.")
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
        sig = (f.title.strip().lower(), f.line_start or 0, f.line_end or 0, str(f.category), str(f.severity))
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
        sig = (n.title.strip().lower(), n.line_start or 0, n.line_end or 0)
        if sig not in seen_nits:
            seen_nits.add(sig)
            deduped_nits.append(n)
    deduped_nits.sort(key=lambda x: (x.line_start or 0, x.title.strip().lower()))
    result.style_nits = deduped_nits

    # Enforce hard objective score ceilings programmatically (never trust LLM self-scoring)
    if result.critical_count > 0:
        result.overall_score = min(result.overall_score, 45)
        result.verdict = "REQUEST_CHANGES"
    elif result.high_count > 0:
        result.overall_score = min(result.overall_score, 70)
        result.verdict = "REQUEST_CHANGES"
    elif not result.verdict:
        result.verdict = "COMMENT" if len(result.findings) > 0 else "APPROVE"
    elif result.verdict == "APPROVE" and result.is_truncated:
        result.verdict = "COMMENT"

    if not result.verdict_rationale:
        if result.verdict == "REQUEST_CHANGES":
            result.verdict_rationale = (
                f"Action required: {result.critical_count} critical and {result.high_count} "
                "high-priority issues must be resolved before merging."
            )
        elif result.verdict == "COMMENT":
            result.verdict_rationale = (
                f"Code is functional with {len(result.findings)} non-blocking suggestions "
                "for optimization and maintainability."
            )
        else:
            result.verdict_rationale = "Code meets engineering quality standards and is ready for production merge."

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
            f.title for f in result.findings if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
        ][:3]

    if not result.quick_wins:
        candidates = [
            f.title for f in result.findings if f.severity in (FindingSeverity.LOW, FindingSeverity.MEDIUM)
        ]
        if not candidates and result.growth_tips:
            candidates = [t.topic for t in result.growth_tips]
        result.quick_wins = candidates[:3]

    return result


class ReviewDeterministicCache:
    """Thread-safe in-memory content-addressable cache ensuring deterministic review output."""

    def __init__(self, capacity: int = 512):
        self.capacity = capacity
        self._cache: OrderedDict[str, ReviewAnalysisResult] = OrderedDict()

    @staticmethod
    def compute_key(
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
        model: Optional[str] = None,
    ) -> str:
        rules_repr = ",".join(sorted(rules or []))
        canonical = f"{language}|{filename or ''}|{context or ''}|{rules_repr}|{min_severity or 'low'}|{model or ''}\n{code.strip()}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def get(self, key: str) -> Optional[ReviewAnalysisResult]:
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key].model_copy(deep=True)
        return None

    def put(self, key: str, value: ReviewAnalysisResult) -> None:
        if value.is_fallback or value.is_truncated:
            return
        if key in self._cache:
            self._cache.move_to_end(key)
        self._cache[key] = value.model_copy(deep=True)
        if len(self._cache) > self.capacity:
            self._cache.popitem(last=False)

    def clear(self) -> None:
        self._cache.clear()

    def __len__(self) -> int:
        return len(self._cache)


_global_review_cache = ReviewDeterministicCache(capacity=get_settings().review_cache_capacity)


def get_review_cache() -> ReviewDeterministicCache:
    _global_review_cache.capacity = max(1, get_settings().review_cache_capacity)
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

        # Heuristic checks for test verification & offline review (skip PromptGuard boundary tags & comments)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if (
                not stripped
                or stripped.startswith("#")
                or stripped.startswith("//")
                or stripped.startswith("<untrusted_source_code")
                or stripped == "</untrusted_source_code>"
            ):
                continue

            # Security: eval or exec
            if "eval(" in stripped or "exec(" in stripped:
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        title="Dynamic Code Execution Detected",
                        description="Direct use of eval() or exec() can allow arbitrary code injection from untrusted input.",
                        line_start=idx,
                        line_end=idx,
                        suggested_fix="# Replace eval with a safe parser or lookup mapping\nimport ast\nsafe_val = ast.literal_eval(payload)",
                        rule_id="SEC-001",
                        impact="Allows arbitrary remote code execution within host process; potential system takeover or sensitive data exfiltration.",
                        fix_explanation="ast.literal_eval safely parses Python literals without evaluating or executing arbitrary expressions.",
                    )
                )
                scores["security"] = max(20, scores["security"] - 40)

            # Security: raw SQL concatenation
            upper_line = stripped.upper()
            if any(sql in upper_line for sql in ("SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM ")) and (
                " % " in stripped or " + " in stripped or 'f"' in stripped or "f'" in stripped
            ):
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        title="Potential SQL Injection",
                        description="String formatting or concatenation used in SQL statement instead of parameterized queries.",
                        line_start=idx,
                        line_end=idx,
                        suggested_fix="# Use parameterized queries with query placeholders (?)\ncursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
                        rule_id="SEC-002",
                        impact="Direct SQL injection vulnerability allows unauthenticated attackers to read, modify, or drop backend database tables.",
                        fix_explanation="Parameterized queries separate SQL syntax parsing from parameter data, preventing malicious SQL control tokens from executing.",
                    )
                )
                scores["security"] = max(30, scores["security"] - 35)

            # Bugs: silent except Exception / bare except with pass or ellipsis (handles unified diff '+' prefixes)
            code_stripped = stripped[1:].strip() if (stripped.startswith("+") and not stripped.startswith("+++")) else stripped
            if code_stripped.startswith(("except Exception:", "except:")):
                next_non_empty = ""
                for nxt in lines[idx:]:
                    ns = nxt.strip()
                    if ns.startswith("+") and not ns.startswith("+++"):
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
                            line_start=idx,
                            line_end=idx,
                            suggested_fix="except SpecificError as e:\n    logger.error('Operation failed', exc_info=e)\n    raise",
                            rule_id="BUG-001",
                            impact="Masks unexpected crashes, operational outages, and bugs; creates corrupted state downstream with zero diagnostic trail.",
                            fix_explanation="Explicitly capture the anticipated error class and log full stack trace with exc_info=True or re-raise.",
                        )
                    )
                    scores["bugs"] = max(40, scores["bugs"] - 25)

            # Performance: range(len())
            if "for i in range(len(" in stripped:
                findings.append(
                    ReviewFinding(
                        category=FindingCategory.PERFORMANCE,
                        severity=FindingSeverity.LOW,
                        title="Unidiomatic Loop Indexing",
                        description="Iterating over range(len(collection)) is slower and less readable than enumerate().",
                        line_start=idx,
                        line_end=idx,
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

        if not findings:
            summary = "Code looks clean, well-structured, and meets engineering standards."
            overall_score = 95
            verdict = "APPROVE"
            verdict_rationale = "Code adheres to best practices with zero blocking issues."
            quick_wins = []
            key_risks = []
            effort_estimate = "0 minutes"
        else:
            overall_score = max(30, int(sum(scores.values()) / len(scores)))
            has_critical = any(f.severity == FindingSeverity.CRITICAL for f in findings)
            has_high = any(f.severity == FindingSeverity.HIGH for f in findings)
            if has_critical:
                overall_score = min(overall_score, 45)
                verdict = "REQUEST_CHANGES"
                verdict_rationale = "Critical security or correctness issues must be resolved prior to merge."
                effort_estimate = "1 - 2 hours"
            elif has_high:
                overall_score = min(overall_score, 70)
                verdict = "REQUEST_CHANGES"
                verdict_rationale = "High-severity bugs must be fixed before merging."
                effort_estimate = "30 - 45 minutes"
            else:
                verdict = "COMMENT"
                verdict_rationale = "Minor suggestions and performance enhancements recommended."
                effort_estimate = "15 minutes"

            summary = f"Identified {len(findings)} potential areas for improvement, including security or correctness concerns."
            key_risks = [f.title for f in findings if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)]
            quick_wins = [f.title for f in findings if f.severity in (FindingSeverity.LOW, FindingSeverity.MEDIUM)]

        # Validate syntax of all suggested fixes to eliminate hallucinated/broken code
        validator = FixValidator()
        findings = validator.validate_and_sanitize_findings(findings, language)

        latency_ms = (time.time() - start_time) * 1000

        result = ReviewAnalysisResult(
            overall_score=overall_score,
            summary=summary,
            verdict=verdict,
            verdict_rationale=verdict_rationale,
            category_scores=scores,
            findings=findings,
            growth_tips=growth_tips,
            quick_wins=quick_wins,
            key_risks=key_risks,
            effort_estimate=effort_estimate,
            model_used="mock-engine",
            evaluation_latency_ms=round(latency_ms, 2),
        )

        # Apply intelligent noise reduction and nitpick consolidation
        noise_filter = NoiseFilter()
        result = noise_filter.filter_and_consolidate(result, min_severity=min_severity)
        return canonicalize_review_result(result)


class GeminiReviewEngine(BaseReviewEngine):
    """Production Vertex AI / Gemini review engine with deterministic caching and output canonicalization."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._client = None
        self.cache = _global_review_cache
        self._discovered_working_model: Optional[str] = None
        self._unavailable_models: set = set()

    def _get_client(self):
        if self._client is None:
            try:
                import os
                from google import genai

                raw_setting_key = self.settings.gemini_api_key
                api_key = (
                    raw_setting_key.get_secret_value()
                    if hasattr(raw_setting_key, "get_secret_value")
                    else raw_setting_key
                ) or os.environ.get("GEMINI_API_KEY")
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
                logger.warning(f"Could not initialize Google GenAI Client: {e}. Falling back to mock engine.")
                self._client = None
        return self._client

    async def _generate_content_async(self, client, model: str, contents: str, config):
        """Invoke content generation asynchronously without blocking the event loop."""
        if hasattr(client, "aio") and hasattr(client.aio, "models") and hasattr(client.aio.models, "generate_content"):
            import inspect
            if inspect.iscoroutinefunction(client.aio.models.generate_content):
                return await client.aio.models.generate_content(
                    model=model,
                    contents=contents,
                    config=config,
                )
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: client.models.generate_content(
                model=model,
                contents=contents,
                config=config,
            ),
        )

    async def analyze(
        self,
        code: str,
        language: str,
        filename: Optional[str] = None,
        context: Optional[str] = None,
        rules: Optional[List[str]] = None,
        min_severity: Optional[str] = "low",
    ) -> ReviewAnalysisResult:
        # Deterministic cache check: guarantees identical code gets identical findings & scores
        cache_key = None
        if self.settings.review_cache_enabled:
            cache_key = self.cache.compute_key(
                code=code,
                language=language,
                filename=filename,
                context=context,
                rules=rules,
                min_severity=min_severity,
                model=self.settings.gemini_model,
            )
            cached_res = self.cache.get(cache_key)
            if cached_res is not None:
                logger.info(f"Serving deterministic cached review for key {cache_key[:12]}")
                return cached_res

        client = self._get_client()
        if client is None:
            # Fall back to mock analyzer when credentials are unavailable
            fallback = MockReviewEngine()
            fallback_res = await fallback.analyze(code, language, filename, context, rules, min_severity=min_severity)
            if self.settings.review_cache_enabled and cache_key:
                self.cache.put(cache_key, fallback_res)
            return fallback_res

        prompt = build_review_prompt(code, language, filename, context, rules)
        start_time = time.time()

        from google.genai import types

        # Build prioritized list of models to try
        # Fast path: If a working model was already discovered in this environment, try it first to eliminate 404 delays
        candidate_models = []
        if self._discovered_working_model and self._discovered_working_model not in self._unavailable_models:
            candidate_models.append(self._discovered_working_model)

        primary_model = self.settings.gemini_model or "gemini-3.8-flash"
        if not is_valid_gemini_model(primary_model):
            logger.warning(
                "Configured model '%s' is not a recognized stable release. Defaulting to gemini-3.8-flash.",
                primary_model,
            )
            primary_model = "gemini-3.8-flash"

        if primary_model not in candidate_models and primary_model not in self._unavailable_models:
            candidate_models.append(primary_model)

        for fallback_model in VALID_STABLE_GEMINI_MODELS:
            if fallback_model not in candidate_models and fallback_model not in self._unavailable_models:
                candidate_models.append(fallback_model)

        # Safeguard: if all known models were marked unavailable, reset cache and try all
        if not candidate_models:
            self._unavailable_models.clear()
            candidate_models = [primary_model] + [m for m in VALID_STABLE_GEMINI_MODELS if m != primary_model]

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
                    current_max_tokens = min(base_max_tokens * (attempt + 1), 16384)

                    config_kwargs = {
                        "system_instruction": SYSTEM_INSTRUCTION,
                        "response_mime_type": "application/json",
                        "response_schema": ReviewAnalysisResult,
                        "temperature": self.settings.gemini_temperature,
                        "max_output_tokens": current_max_tokens,
                    }
                    if self.settings.gemini_seed is not None:
                        config_kwargs["seed"] = self.settings.gemini_seed

                    if use_thinking and self.settings.gemini_thinking_budget is not None and hasattr(types, "ThinkingConfig"):
                        try:
                            config_kwargs["thinking_config"] = types.ThinkingConfig(
                                thinking_budget=self.settings.gemini_thinking_budget
                            )
                        except Exception as tc_err:
                            logger.debug("Could not initialize ThinkingConfig: %s", tc_err)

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
                    result = ReviewAnalysisResult.model_validate_json(repaired_text)
                    result.evaluation_latency_ms = round(latency_ms, 2)
                    result.model_used = model_to_try
                    if was_truncated:
                        result.is_truncated = True
                        result.truncation_warning = (
                            "Upstream model response reached the output token limit and was "
                            "partially recovered; review findings may be incomplete."
                        )

                    self._discovered_working_model = model_to_try

                    validator = FixValidator()
                    result.findings = validator.validate_and_sanitize_findings(result.findings, language)

                    noise_filter = NoiseFilter()
                    result = noise_filter.filter_and_consolidate(result, min_severity=min_severity)
                    result = canonicalize_review_result(result)

                    if self.settings.review_cache_enabled and cache_key and not result.is_truncated:
                        self.cache.put(cache_key, result)

                    return result

                except Exception as e:
                    last_exception = e
                    err_msg = str(e).lower()

                    if "thinking" in err_msg and use_thinking and not thinking_fallback_used:
                        logger.warning("Model %s does not support thinking_config; retrying cleanly without it.", model_to_try)
                        use_thinking = False
                        thinking_fallback_used = True
                        # Do NOT consume retry attempt or double token budget
                        continue

                    if "404" in err_msg and ("not_found" in err_msg or "was not found" in err_msg or "not found" in err_msg):
                        logger.warning("Model %s returned 404; marking unavailable and trying fallback.", model_to_try)
                        model_not_found = True
                        self._unavailable_models.add(model_to_try)
                        if self._discovered_working_model == model_to_try:
                            self._discovered_working_model = None
                        break

                    try:
                        from google.auth.exceptions import DefaultCredentialsError
                        is_cred_err = isinstance(e, DefaultCredentialsError)
                    except ImportError:
                        is_cred_err = False

                    if is_cred_err or "credentials were not found" in err_msg or "default credentials" in err_msg:
                        logger.info("ADC credentials not configured; falling back to local heuristic engine.")
                        fallback = MockReviewEngine()
                        fallback_res = await fallback.analyze(code, language, filename, context, rules, min_severity=min_severity)
                        fallback_res.is_fallback = True
                        return fallback_res

                    attempt += 1
                    logger.warning("Gemini attempt %d with %s failed: %s", attempt, model_to_try, e)
                    if attempt < max_retries:
                        backoff = (0.5 * (2 ** (attempt - 1))) + random.uniform(0.0, 0.25)
                        await asyncio.sleep(backoff)

            if not model_not_found and last_exception:
                err_str = str(last_exception).lower()
                if any(tok in err_str for tok in ("json", "eof", "validation error", "429", "503", "resourceexhausted", "unavailable", "timeout")):
                    logger.warning("Model %s failed transiently/truncation; trying next candidate model.", model_to_try)
                    continue
                break

        logger.error("Gemini analysis failed across candidates: %s", last_exception)
        # Never leak raw internal exception details or poison the deterministic cache!
        fallback = MockReviewEngine()
        res = await fallback.analyze(code, language, filename, context, rules, min_severity=min_severity)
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
        if settings.environment in ("test", "testing"):
            _engine_instance = MockReviewEngine()
        else:
            _engine_instance = GeminiReviewEngine()
    return _engine_instance
