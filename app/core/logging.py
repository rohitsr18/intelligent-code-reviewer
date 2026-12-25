import json
import logging
import sys
from typing import Any, Dict
from app.security.sanitizer import CodeSanitizer

_SENSITIVE_LABEL_KEYS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
)

_log_sanitizer = CodeSanitizer()


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return _log_sanitizer.sanitize(value).sanitized_code
    if isinstance(value, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(term in key_lower for term in _SENSITIVE_LABEL_KEYS):
                cleaned[str(k)] = "<REDACTED_LOG_FIELD>"
            else:
                cleaned[str(k)] = _scrub_value(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item) for item in value]
    return value


class SafeJsonFormatter(logging.Formatter):
    """Outputs Google Cloud Logging JSON format with active secret/PII redaction."""

    def format(self, record: logging.LogRecord) -> str:
        safe_message = _log_sanitizer.sanitize(record.getMessage()).sanitized_code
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
            entry["exception"] = _log_sanitizer.sanitize(raw_exc).sanitized_code

        return json.dumps(entry)


def setup_logging(level: str = "INFO", json_format: bool = False) -> None:
    root = logging.getLogger()
    root.setLevel(level.upper())

    for handler in root.handlers[:]:
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    if json_format:
        handler.setFormatter(SafeJsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )

    root.addHandler(handler)
