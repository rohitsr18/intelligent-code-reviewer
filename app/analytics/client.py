"""Hardened BigQuery analytics & historical rules backend.

Fixes:
- Strict \\Z-anchored project/dataset/table identifier validation (no trailing \\n or dataset hyphens)
- Thread-safe lazy initialization with transient-failure retry (no permanent latch)
- Deterministic `row_ids` on `insert_rows_json` (idempotent streaming inserts)
- `QUALIFY ROW_NUMBER()` BEFORE `WHERE is_active = TRUE` (deactivated rules stay deactivated)
- Fail-closed empty `user_id` tenant filter rejection
- Partition-bounded telemetry queries & capped active rules LIMIT
- GDPR export/delete/anonymize methods (with streaming-buffer graceful deferral)
"""

import asyncio
import hashlib
import logging
import re
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional

from app.analytics.models import (
    HistoricalRule,
    ReviewAnalyticsEvent,
    RuleCategory,
    RuleSeverity,
    pseudonymize_email,
)
from app.core.config import get_settings

logger = logging.getLogger(__name__)

_BQ_PROJECT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}\Z")
_BQ_DATASET_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}\Z")
_BQ_TABLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_MAX_IN_MEMORY_EVENTS = 5_000
_MAX_ACTIVE_RULES_LIMIT = 100


def _validate_bq_identifier(value: str, label: str) -> str:
    label_low = label.lower()
    if "project" in label_low:
        pattern = _BQ_PROJECT_RE
    elif "dataset" in label_low:
        pattern = _BQ_DATASET_RE
    else:
        pattern = _BQ_TABLE_RE
    if not value or not pattern.fullmatch(value):
        raise ValueError(f"Invalid BigQuery {label} identifier: {value!r}")
    return value


def _validate_user_filter(user_id: Optional[str]) -> None:
    if user_id is not None and user_id == "":
        raise ValueError("user_id filter cannot be empty string")


DEFAULT_SEED_RULES = [
    HistoricalRule(
        rule_id="SEC-001",
        title="Disallow Dynamic Code Execution",
        language="all",
        category=RuleCategory.SECURITY,
        severity=RuleSeverity.CRITICAL,
        pattern_or_anti_pattern="Direct use of eval(), exec(), or Function() constructor with untrusted input.",
        guidance="Use deterministic parsing, AST node validation, or structured lookups instead of dynamic evaluation.",
        tags=["security", "cwe-95", "injection"],
        is_active=True,
    ),
    HistoricalRule(
        rule_id="SEC-002",
        title="Enforce Parameterized SQL Queries",
        language="all",
        category=RuleCategory.SECURITY,
        severity=RuleSeverity.CRITICAL,
        pattern_or_anti_pattern="String interpolation, f-strings, or raw concatenation inside database queries.",
        guidance="Always use parameterized query bindings or ORM query builders to prevent SQL injection vulnerabilities.",
        tags=["security", "owasp-a03", "sql-injection"],
        is_active=True,
    ),
    HistoricalRule(
        rule_id="PERF-PY-001",
        title="Avoid Index-Based Iteration in Python",
        language="python",
        category=RuleCategory.PERFORMANCE,
        severity=RuleSeverity.LOW,
        pattern_or_anti_pattern="Iterating using range(len(collection)) instead of enumerate() or direct iteration.",
        guidance="Use `for idx, item in enumerate(collection):` for clean, idiomatic, and faster iteration.",
        tags=["performance", "idiomatic-python", "clean-code"],
        is_active=True,
    ),
    HistoricalRule(
        rule_id="ARCH-GEN-001",
        title="Avoid Silent Exception Swallowing",
        language="all",
        category=RuleCategory.BUG,
        severity=RuleSeverity.HIGH,
        pattern_or_anti_pattern="Bare `except:` or catching generic `Exception` with a pass statement.",
        guidance="Catch specific exception types, log context, and either handle gracefully or re-raise.",
        tags=["reliability", "error-handling"],
        is_active=True,
    ),
]


class BaseBigQueryBackend(ABC):
    @abstractmethod
    async def insert_rules(self, rules: List[HistoricalRule]) -> int:
        pass

    @abstractmethod
    async def get_active_rules(self, language: Optional[str] = None) -> List[HistoricalRule]:
        pass

    @abstractmethod
    async def insert_analytics_event(self, event: ReviewAnalyticsEvent) -> bool:
        pass

    @abstractmethod
    async def get_analytics_events(
        self, user_id: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        pass

    @abstractmethod
    async def export_user_events(self, user_id: str) -> List[Dict[str, Any]]:
        pass

    @abstractmethod
    async def delete_user_events(self, user_id: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def anonymize_rule_creator(self, user_email: str) -> Dict[str, Any]:
        pass


class InMemoryBigQueryBackend(BaseBigQueryBackend):
    """Bounded in-memory fallback backend for local development and CI tests."""

    def __init__(self, seed: bool = True, max_events: int = _MAX_IN_MEMORY_EVENTS) -> None:
        self._rules: Dict[str, HistoricalRule] = {}
        self._events: Deque[Dict[str, Any]] = deque(maxlen=max(1, max_events))
        self._event_ids: set = set()

        if seed:
            for rule in DEFAULT_SEED_RULES:
                self._rules[rule.rule_id] = rule

    async def insert_rules(self, rules: List[HistoricalRule]) -> int:
        count = 0
        for rule in rules:
            self._rules[rule.rule_id] = rule
            count += 1
        return count

    async def get_active_rules(self, language: Optional[str] = None) -> List[HistoricalRule]:
        active = [r for r in self._rules.values() if r.is_active]
        if language:
            lang_clean = language.strip().lower()
            active = [r for r in active if r.language in (lang_clean, "all", "*")]
        return active[:_MAX_ACTIVE_RULES_LIMIT]

    async def insert_analytics_event(self, event: ReviewAnalyticsEvent) -> bool:
        # Idempotent by review_id (matches BigQuery row_ids behavior)
        row = event.to_bigquery_row()
        if any(e.get("review_id") == event.review_id for e in self._events):
            return True
        self._events.append(row)
        return True

    async def get_analytics_events(
        self, user_id: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        _validate_user_filter(user_id)
        safe_limit = max(1, min(int(limit), 500))
        filtered = list(self._events)
        if user_id is not None:
            filtered = [e for e in filtered if e.get("user_id") == user_id]
        filtered.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
        return filtered[:safe_limit]

    async def export_user_events(self, user_id: str) -> List[Dict[str, Any]]:
        _validate_user_filter(user_id)
        return [dict(e) for e in self._events if e.get("user_id") == user_id]

    async def delete_user_events(self, user_id: str) -> Dict[str, Any]:
        _validate_user_filter(user_id)
        before = len(self._events)
        retained = [e for e in self._events if e.get("user_id") != user_id]
        self._events.clear()
        self._events.extend(retained)
        return {"status": "deleted", "events_deleted": before - len(retained)}

    async def anonymize_rule_creator(self, user_email: str) -> Dict[str, Any]:
        if not user_email:
            return {"status": "noop", "rules_anonymized": 0}
        target = user_email.strip().lower()
        pseudo = pseudonymize_email(target)
        updated = 0
        for rule in self._rules.values():
            creator = (rule.created_by or "").strip().lower()
            if creator in (target, pseudo):
                rule.created_by = "deleted-user"
                updated += 1
        return {"status": "anonymized", "rules_anonymized": updated}


class ProductionBigQueryBackend(BaseBigQueryBackend):
    """Production BigQuery backend with validated identifiers, idempotent inserts, and GDPR ops."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._fallback = InMemoryBigQueryBackend(seed=True)
        self._client: Any = None
        self._initialized = False
        self._last_init_fail_at: float = 0.0
        self._init_lock = threading.Lock()

    def _allow_fallback(self) -> bool:
        return not self.settings.is_production

    def _table_fqn(self, table_name: str) -> str:
        project = _validate_bq_identifier(self.settings.gcp_project_id, "project_id")
        dataset = _validate_bq_identifier(self.settings.bq_dataset_id, "dataset_id")
        table = _validate_bq_identifier(table_name, "table_id")
        return f"{project}.{dataset}.{table}"

    def _get_client(self):
        if self._client is not None:
            return self._client
        if self._initialized:
            if self._last_init_fail_at == 0.0:
                return None
            if (time.monotonic() - self._last_init_fail_at) < 30.0:
                return None
        with self._init_lock:
            if self._client is not None:
                return self._client
            if self._initialized and (
                self._last_init_fail_at == 0.0
                or (time.monotonic() - self._last_init_fail_at) < 30.0
            ):
                return None
            try:
                from google.cloud import bigquery

                temp_client = bigquery.Client(
                    project=self.settings.gcp_project_id,
                    location=self.settings.gcp_location,
                )
                self._ensure_dataset_and_tables(temp_client)
                self._client = temp_client
                self._initialized = True
                self._last_init_fail_at = 0.0
            except Exception as e:
                self._initialized = True
                self._last_init_fail_at = time.monotonic()
                if self.settings.is_production:
                    logger.error(
                        "BigQuery initialization failed in production (%s)", type(e).__name__
                    )
                else:
                    logger.warning(
                        "BigQuery unavailable (%s); using bounded in-memory store.",
                        type(e).__name__,
                    )
                self._client = None
        return self._client

    def _ensure_dataset_and_tables(self, client: Any = None) -> None:
        target_client = client if client is not None else self._client
        if target_client is None:
            return
        from google.cloud import bigquery

        from app.analytics.schemas import (
            HISTORICAL_RULES_SCHEMA,
            REVIEW_EVENTS_CLUSTERING_FIELDS,
            REVIEW_EVENTS_PARTITION_FIELD,
            REVIEW_EVENTS_SCHEMA,
        )

        proj = _validate_bq_identifier(self.settings.gcp_project_id, "project_id")
        ds = _validate_bq_identifier(self.settings.bq_dataset_id, "dataset_id")
        dataset_ref = bigquery.DatasetReference(proj, ds)
        try:
            target_client.get_dataset(dataset_ref)
        except Exception as e:
            if "NotFound" in type(e).__name__ or "not found" in str(e).lower() or "404" in str(e):
                dataset = bigquery.Dataset(dataset_ref)
                dataset.location = self.settings.gcp_location
                dataset.default_partition_expiration_ms = (
                    self.settings.telemetry_retention_days * 86_400_000
                )
                target_client.create_dataset(dataset, exists_ok=True)
            else:
                logger.error("BigQuery get_dataset error (%s)", type(e).__name__)
                return

        rules_table_id = self._table_fqn(self.settings.bq_rules_table)
        try:
            target_client.get_table(rules_table_id)
        except Exception as e:
            if "NotFound" in type(e).__name__ or "not found" in str(e).lower() or "404" in str(e):
                rules_table = bigquery.Table(rules_table_id, schema=HISTORICAL_RULES_SCHEMA)
                target_client.create_table(rules_table, exists_ok=True)
            else:
                logger.error("BigQuery get_table(rules) error (%s)", type(e).__name__)

        events_table_id = self._table_fqn(self.settings.bq_reviews_table)
        try:
            target_client.get_table(events_table_id)
        except Exception as e:
            if "NotFound" in type(e).__name__ or "not found" in str(e).lower() or "404" in str(e):
                events_table = bigquery.Table(events_table_id, schema=REVIEW_EVENTS_SCHEMA)
                events_table.time_partitioning = bigquery.TimePartitioning(
                    type_=bigquery.TimePartitioningType.DAY,
                    field=REVIEW_EVENTS_PARTITION_FIELD,
                    expiration_ms=self.settings.telemetry_retention_days * 86_400_000,
                )
                events_table.clustering_fields = REVIEW_EVENTS_CLUSTERING_FIELDS
                target_client.create_table(events_table, exists_ok=True)
            else:
                logger.error("BigQuery get_table(events) error (%s)", type(e).__name__)

    async def insert_rules(self, rules: List[HistoricalRule]) -> int:
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.insert_rules(rules)
            raise RuntimeError("BigQuery backend unavailable in production")

        table_id = self._table_fqn(self.settings.bq_rules_table)
        rows = []
        row_ids = []
        for r in rules:
            created_iso = r.created_at.isoformat()
            rows.append(
                {
                    "rule_id": r.rule_id,
                    "title": r.title,
                    "language": r.language,
                    "category": r.category.value,
                    "severity": r.severity.value,
                    "pattern_or_anti_pattern": r.pattern_or_anti_pattern,
                    "guidance": r.guidance,
                    "tags": r.tags,
                    "is_active": r.is_active,
                    "created_at": created_iso,
                    "created_by": (
                        pseudonymize_email(r.created_by)
                        if "@" in (r.created_by or "")
                        else (r.created_by or "system")
                    ),
                }
            )
            row_ids.append(
                hashlib.sha256(
                    f"{r.rule_id}:{created_iso}:{int(r.is_active)}".encode()
                ).hexdigest()[:32]
            )

        try:
            errors = await asyncio.to_thread(
                lambda: client.insert_rows_json(table_id, rows, row_ids=row_ids)
            )
            if errors:
                logger.error("BigQuery rules streaming insert errors: %d row(s)", len(errors))
                raise RuntimeError(f"BigQuery rule insert failed: {len(errors)} error(s)")
            return len(rules)
        except Exception as e:
            logger.error("BigQuery rule insert error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.insert_rules(rules)
            raise

    async def get_active_rules(self, language: Optional[str] = None) -> List[HistoricalRule]:
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_active_rules(language)
            raise RuntimeError("BigQuery backend unavailable in production")

        from google.cloud import bigquery

        table_id = f"`{self._table_fqn(self.settings.bq_rules_table)}`"

        # Rank ALL versions FIRST so newer `is_active = FALSE` rows keep deactivated rules inactive!
        query = f"""
            WITH ranked AS (
                SELECT rule_id, title, language, category, severity,
                       pattern_or_anti_pattern, guidance, tags, is_active,
                       created_at, created_by
                FROM {table_id}
                QUALIFY ROW_NUMBER() OVER (PARTITION BY rule_id ORDER BY created_at DESC, is_active ASC) = 1
            )
            SELECT rule_id, title, language, category, severity,
                   pattern_or_anti_pattern, guidance, tags, is_active,
                   created_at, created_by
            FROM ranked
            WHERE is_active = TRUE
        """
        params = [bigquery.ScalarQueryParameter("limit", "INT64", _MAX_ACTIVE_RULES_LIMIT)]
        if language:
            query += " AND (LOWER(language) = @lang OR LOWER(language) IN ('all', '*'))"
            params.append(bigquery.ScalarQueryParameter("lang", "STRING", language.strip().lower()))
        query += " ORDER BY created_at DESC LIMIT @limit"
        job_config = bigquery.QueryJobConfig(query_parameters=params)

        def _exec_query():
            job = client.query(query, job_config=job_config)
            return list(job.result())

        try:
            results = await asyncio.to_thread(_exec_query)
            rules: List[HistoricalRule] = []
            for row in results:
                cat_raw = str(row.category or "").strip().lower()
                cat_val = "bug" if cat_raw == "bugs" else cat_raw
                sev_val = str(row.severity or "").strip().lower()
                if (
                    cat_val not in RuleCategory._value2member_map_
                    or sev_val not in RuleSeverity._value2member_map_
                ):
                    logger.warning(
                        "Skipping rule row %s with unrecognized enum values",
                        getattr(row, "rule_id", "?"),
                    )
                    continue
                rules.append(
                    HistoricalRule(
                        rule_id=row.rule_id,
                        title=row.title,
                        language=row.language,
                        category=RuleCategory(cat_val),
                        severity=RuleSeverity(sev_val),
                        pattern_or_anti_pattern=row.pattern_or_anti_pattern,
                        guidance=row.guidance,
                        tags=list(row.tags or []),
                        is_active=bool(row.is_active),
                        created_at=(
                            row.created_at
                            if isinstance(row.created_at, datetime)
                            else datetime.now(timezone.utc)
                        ),
                        created_by=row.created_by or "system",
                    )
                )
            return rules
        except Exception as e:
            logger.error("BigQuery rule query error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.get_active_rules(language)
            raise

    async def insert_analytics_event(self, event: ReviewAnalyticsEvent) -> bool:
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.insert_analytics_event(event)
            raise RuntimeError("BigQuery backend unavailable in production")

        table_id = self._table_fqn(self.settings.bq_reviews_table)
        row = event.to_bigquery_row()

        try:
            errors = await asyncio.to_thread(
                lambda: client.insert_rows_json(table_id, [row], row_ids=[event.review_id])
            )
            if errors:
                logger.error("BigQuery event insert errors: %d row(s)", len(errors))
                return False
            return True
        except Exception as e:
            logger.error("BigQuery streaming error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.insert_analytics_event(event)
            return False

    async def get_analytics_events(
        self, user_id: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        _validate_user_filter(user_id)
        safe_limit = max(1, min(int(limit), 500))
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.get_analytics_events(user_id=user_id, limit=safe_limit)
            raise RuntimeError("BigQuery backend unavailable in production")

        from google.cloud import bigquery

        table_id = f"`{self._table_fqn(self.settings.bq_reviews_table)}`"
        since = datetime.now(timezone.utc) - timedelta(days=self.settings.telemetry_retention_days)
        params = [
            bigquery.ScalarQueryParameter("since", "TIMESTAMP", since),
            bigquery.ScalarQueryParameter("limit", "INT64", safe_limit),
        ]
        query = (
            "SELECT review_id, user_id, timestamp, filename, language, original_line_count, "
            "sanitized_secrets_count, prompt_risk_score, overall_score, total_findings, "
            "findings_critical, findings_high, findings_medium, findings_low, findings_info, "
            "model_used, evaluation_latency_ms, rules_applied_count, matched_rule_ids, review_status "
            f"FROM {table_id} WHERE timestamp >= @since"
        )
        if user_id is not None:
            query += " AND user_id = @user_id"
            params.append(bigquery.ScalarQueryParameter("user_id", "STRING", user_id))
        query += " ORDER BY timestamp DESC LIMIT @limit"
        job_config = bigquery.QueryJobConfig(query_parameters=params)

        def _exec_query():
            job = client.query(query, job_config=job_config)
            return [dict(row.items()) for row in job.result()]

        try:
            return await asyncio.to_thread(_exec_query)
        except Exception as e:
            logger.error("BigQuery query error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.get_analytics_events(user_id=user_id, limit=safe_limit)
            raise

    async def export_user_events(self, user_id: str) -> List[Dict[str, Any]]:
        _validate_user_filter(user_id)
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.export_user_events(user_id)
            raise RuntimeError("BigQuery backend unavailable in production")

        from google.cloud import bigquery

        table_id = f"`{self._table_fqn(self.settings.bq_reviews_table)}`"
        since = datetime.now(timezone.utc) - timedelta(days=self.settings.telemetry_retention_days)
        query = (
            "SELECT review_id, user_id, timestamp, filename, language, original_line_count, "
            "sanitized_secrets_count, prompt_risk_score, overall_score, total_findings, "
            "findings_critical, findings_high, findings_medium, findings_low, findings_info, "
            "model_used, evaluation_latency_ms, rules_applied_count, matched_rule_ids, review_status "
            f"FROM {table_id} WHERE timestamp >= @since AND user_id = @user_id "
            "ORDER BY timestamp DESC, review_id ASC LIMIT @page_size OFFSET @offset"
        )
        page_size = 500
        max_export_rows = 5000
        collected: List[Dict[str, Any]] = []

        def _fetch_page(offset: int) -> List[Dict[str, Any]]:
            job_config = bigquery.QueryJobConfig(
                query_parameters=[
                    bigquery.ScalarQueryParameter("since", "TIMESTAMP", since),
                    bigquery.ScalarQueryParameter("user_id", "STRING", user_id),
                    bigquery.ScalarQueryParameter("page_size", "INT64", page_size),
                    bigquery.ScalarQueryParameter("offset", "INT64", offset),
                ]
            )
            job = client.query(query, job_config=job_config)
            return [dict(row.items()) for row in job.result()]

        try:
            for offset in range(0, max_export_rows, page_size):
                page = await asyncio.to_thread(_fetch_page, offset)
                collected.extend(page)
                if len(page) < page_size:
                    break
            return collected
        except Exception as e:
            logger.error("BigQuery export_user_events error (%s)", type(e).__name__)
            if self._allow_fallback():
                return await self._fallback.export_user_events(user_id)
            raise

    async def delete_user_events(self, user_id: str) -> Dict[str, Any]:
        _validate_user_filter(user_id)
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.delete_user_events(user_id)
            raise RuntimeError("BigQuery backend unavailable in production")

        from google.cloud import bigquery

        table_id = f"`{self._table_fqn(self.settings.bq_reviews_table)}`"
        query = f"DELETE FROM {table_id} WHERE user_id = @user_id"
        job_config = bigquery.QueryJobConfig(
            query_parameters=[bigquery.ScalarQueryParameter("user_id", "STRING", user_id)]
        )

        def _exec_delete():
            job = client.query(query, job_config=job_config)
            job.result()
            return getattr(job, "num_dml_affected_rows", 0) or 0

        try:
            count = await asyncio.to_thread(_exec_delete)
            return {"status": "deleted", "events_deleted": int(count)}
        except Exception as e:
            msg = str(e).lower()
            if "streaming buffer" in msg:
                logger.warning(
                    "BigQuery rows still in streaming buffer for user deletion; manual/operator retry required."
                )
                return {"status": "pending_streaming_buffer", "events_deleted": 0}
            logger.error("BigQuery delete_user_events error (%s)", type(e).__name__)
            return {"status": "error", "events_deleted": 0}

    async def anonymize_rule_creator(self, user_email: str) -> Dict[str, Any]:
        if not user_email:
            return {"status": "noop", "rules_anonymized": 0}
        client = await asyncio.to_thread(self._get_client)
        if client is None:
            if self._allow_fallback():
                return await self._fallback.anonymize_rule_creator(user_email)
            raise RuntimeError("BigQuery backend unavailable in production")

        from google.cloud import bigquery

        table_id = f"`{self._table_fqn(self.settings.bq_rules_table)}`"
        target = user_email.strip().lower()
        pseudo = pseudonymize_email(target)
        query = (
            f"UPDATE {table_id} SET created_by = 'deleted-user' "
            "WHERE LOWER(TRIM(created_by)) IN (@email, @pseudo)"
        )
        job_config = bigquery.QueryJobConfig(
            query_parameters=[
                bigquery.ScalarQueryParameter("pseudo", "STRING", pseudo),
                bigquery.ScalarQueryParameter("email", "STRING", target),
            ]
        )

        def _exec_update():
            job = client.query(query, job_config=job_config)
            job.result()
            return getattr(job, "num_dml_affected_rows", 0) or 0

        try:
            count = await asyncio.to_thread(_exec_update)
            return {"status": "anonymized", "rules_anonymized": int(count)}
        except Exception as e:
            if "streaming buffer" in str(e).lower():
                return {"status": "pending_streaming_buffer", "rules_anonymized": 0}
            logger.error("BigQuery anonymize_rule_creator error (%s)", type(e).__name__)
            return {"status": "error", "rules_anonymized": 0}


_backend_instance: Optional[BaseBigQueryBackend] = None


def get_bigquery_backend() -> BaseBigQueryBackend:
    global _backend_instance
    if _backend_instance is None:
        settings = get_settings()
        if settings.environment.strip().lower() in ("test", "testing"):
            _backend_instance = InMemoryBigQueryBackend(seed=True)
        else:
            _backend_instance = ProductionBigQueryBackend()
    return _backend_instance
