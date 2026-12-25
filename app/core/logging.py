import json
import logging
import sys
from typing import Any, Dict, Optional, Set

from app.security.sanitizer import CodeSanitizer, get_cached_sanitizer

_MAX_SCRUB_DEPTH = 16
_SENSITIVE_LABEL_KEYS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "x-api-key",
    "access_key",
    "authorization",
    "proxy-authorization",
    "cookie",
    "credential",
    "private_key",
    "private-key",
    "ssn",
    "email",
    "phone",
    "credit_card",
    "card_number",
    "card-number",
    "jwt",
    "bearer",
    "signature",
    "dsn",
    "session_id",
    "x-goog-iap-jwt-assertion",
)


def _get_log_sanitizer() -> CodeSanitizer:
    try:
        from app.core.config import get_settings

        threshold = float(get_settings().entropy_threshold)
    except Exception:
        threshold = 4.5
    return get_cached_sanitizer(threshold)


def _scrub_value(value: Any, _seen: Optional[Set[int]] = None, _depth: int = 0) -> Any:
    if _depth > _MAX_SCRUB_DEPTH:
        return "<MAX_DEPTH_EXCEEDED>"
    if _seen is None:
        _seen = set()
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, str):
        return _get_log_sanitizer().sanitize(value).sanitized_code
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in _seen:
            return "<CIRCULAR_REF>"
        _seen.add(obj_id)
        try:
            sanitizer = _get_log_sanitizer()
            cleaned: Dict[str, Any] = {}
            for k, v in value.items():
                try:
                    raw_key = str(k)
                except Exception:
                    raw_key = "<UNSTRINGIFIABLE_KEY>"
                safe_key = sanitizer.sanitize(raw_key).sanitized_code
                key_lower = raw_key.lower()
                if any(term in key_lower for term in _SENSITIVE_LABEL_KEYS):
                    cleaned[safe_key] = "<REDACTED_LOG_FIELD>"
                else:
                    cleaned[safe_key] = _scrub_value(v, _seen, _depth + 1)
            return cleaned
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (list, tuple, set)):
        obj_id = id(value)
        if obj_id in _seen:
            return "<CIRCULAR_REF>"
        _seen.add(obj_id)
        try:
            return [_scrub_value(item, _seen, _depth + 1) for item in value]
        finally:
            _seen.discard(obj_id)
    if isinstance(value, bytes):
        return _get_log_sanitizer().sanitize(value.decode("utf-8", errors="replace")).sanitized_code
    try:
        rendered = str(value)
    except Exception:
        return "<UNSTRINGIFIABLE_VALUE>"
    return _get_log_sanitizer().sanitize(rendered).sanitized_code


class SafeTextFormatter(logging.Formatter):
    """Plain-text formatter for local dev with active secret/PII redaction and CRLF escaping."""

    def format(self, record: logging.LogRecord) -> str:
        raw = super().format(record).replace("\r", "\\r").replace("\n", "\\n")
        return _get_log_sanitizer().sanitize(raw).sanitized_code


class SafeJsonFormatter(logging.Formatter):
    """Outputs Google Cloud Logging JSON format with active secret/PII redaction."""

    def format(self, record: logging.LogRecord) -> str:
        sanitizer = _get_log_sanitizer()
        safe_message = sanitizer.sanitize(record.getMessage()).sanitized_code
        entry: Dict[str, Any] = {
            "severity": record.levelname,
            "message": safe_message,
            "logger": record.name,
            "timestamp": self.formatTime(record, self.datefmt),
        }

        if hasattr(record, "props") and isinstance(record.props, dict):
            entry["labels"] = _scrub_value(record.props)

        if record.exc_info:
            raw_exc = self.formatException(record.exc_info)
            entry["exception"] = sanitizer.sanitize(raw_exc).sanitized_code

        return json.dumps(entry, default=str)


_LOG_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def setup_logging(level: str = "INFO", json_format: bool = False) -> None:
    root = logging.getLogger()
    normalized_level = (level or "INFO").strip().upper()
    root.setLevel(_LOG_LEVELS.get(normalized_level, logging.INFO))

    for handler in root.handlers[:]:
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    if json_format:
        handler.setFormatter(SafeJsonFormatter())
    else:
        handler.setFormatter(
            SafeTextFormatter(
                fmt="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )

    root.addHandler(handler)
