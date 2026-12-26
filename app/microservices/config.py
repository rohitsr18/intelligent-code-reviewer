"""Configuration and fail-closed validation for fault-isolated microservices."""

from functools import lru_cache
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import get_settings

ALL_SERVICE_NAMES: Tuple[str, ...] = (
    "gateway",
    "security-dlp",
    "static-analysis",
    "review-orchestrator",
    "storage-privacy",
    "analytics-rules",
    "integrations",
    "autofix",
    "tuning-adapters",
    "billing-tax",
    "monitoring-alerts",
    "public-site",
    "admin-portal",
)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class MicroservicesSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = Field(default="monolith", alias="SERVICE_NAME")
    internal_auth_mode: str = Field(default="auto", alias="INTERNAL_AUTH_MODE")
    internal_service_token: Optional[SecretStr] = Field(
        default=None, alias="INTERNAL_SERVICE_TOKEN"
    )
    internal_oidc_audience: str = Field(default="", alias="INTERNAL_OIDC_AUDIENCE")

    # Downstream service base URLs (empty means unconfigured / standalone)
    security_dlp_url: str = Field(default="", alias="SECURITY_DLP_URL")
    static_analysis_url: str = Field(default="", alias="STATIC_ANALYSIS_URL")
    review_orchestrator_url: str = Field(default="", alias="REVIEW_ORCHESTRATOR_URL")
    storage_privacy_url: str = Field(default="", alias="STORAGE_PRIVACY_URL")
    analytics_rules_url: str = Field(default="", alias="ANALYTICS_RULES_URL")
    integrations_url: str = Field(default="", alias="INTEGRATIONS_URL")
    autofix_url: str = Field(default="", alias="AUTOFIX_URL")
    tuning_adapters_url: str = Field(default="", alias="TUNING_ADAPTERS_URL")
    billing_tax_url: str = Field(default="", alias="BILLING_TAX_URL")
    monitoring_alerts_url: str = Field(default="", alias="MONITORING_ALERTS_URL")
    public_site_url: str = Field(default="", alias="PUBLIC_SITE_URL")
    admin_portal_url: str = Field(default="", alias="ADMIN_PORTAL_URL")

    # Per-service call timeouts (seconds)
    dlp_timeout_seconds: float = Field(default=10.0, ge=0.5, le=60.0, alias="DLP_TIMEOUT_SECONDS")
    static_analysis_timeout_seconds: float = Field(
        default=15.0, ge=0.5, le=60.0, alias="STATIC_ANALYSIS_TIMEOUT_SECONDS"
    )
    review_orchestrator_timeout_seconds: float = Field(
        default=60.0, ge=1.0, le=180.0, alias="REVIEW_ORCHESTRATOR_TIMEOUT_SECONDS"
    )
    storage_timeout_seconds: float = Field(
        default=20.0, ge=0.5, le=60.0, alias="STORAGE_TIMEOUT_SECONDS"
    )
    analytics_timeout_seconds: float = Field(
        default=15.0, ge=0.5, le=60.0, alias="ANALYTICS_TIMEOUT_SECONDS"
    )
    integrations_timeout_seconds: float = Field(
        default=20.0, ge=0.5, le=60.0, alias="INTEGRATIONS_TIMEOUT_SECONDS"
    )
    autofix_timeout_seconds: float = Field(
        default=45.0, ge=1.0, le=120.0, alias="AUTOFIX_TIMEOUT_SECONDS"
    )
    tuning_timeout_seconds: float = Field(
        default=45.0, ge=1.0, le=120.0, alias="TUNING_TIMEOUT_SECONDS"
    )
    billing_tax_timeout_seconds: float = Field(
        default=15.0, ge=0.5, le=60.0, alias="BILLING_TAX_TIMEOUT_SECONDS"
    )
    monitoring_alerts_timeout_seconds: float = Field(
        default=10.0, ge=0.5, le=60.0, alias="MONITORING_ALERTS_TIMEOUT_SECONDS"
    )
    public_site_timeout_seconds: float = Field(
        default=15.0, ge=0.5, le=60.0, alias="PUBLIC_SITE_TIMEOUT_SECONDS"
    )
    admin_portal_timeout_seconds: float = Field(
        default=15.0, ge=0.5, le=60.0, alias="ADMIN_PORTAL_TIMEOUT_SECONDS"
    )

    # Resilience defaults
    cb_failure_threshold: int = Field(default=5, ge=1, le=50, alias="CB_FAILURE_THRESHOLD")
    cb_recovery_timeout_seconds: float = Field(
        default=30.0, ge=1.0, le=300.0, alias="CB_RECOVERY_TIMEOUT_SECONDS"
    )
    cb_half_open_max_calls: int = Field(default=2, ge=1, le=10, alias="CB_HALF_OPEN_MAX_CALLS")
    bulkhead_default_max_concurrent: int = Field(
        default=32, ge=1, le=512, alias="BULKHEAD_DEFAULT_MAX_CONCURRENT"
    )
    bulkhead_wait_timeout_seconds: float = Field(
        default=2.0, ge=0.05, le=30.0, alias="BULKHEAD_WAIT_TIMEOUT_SECONDS"
    )
    max_retries_get: int = Field(default=2, ge=0, le=5, alias="MAX_RETRIES_GET")

    def resolved_auth_mode(self) -> str:
        mode = (self.internal_auth_mode or "auto").strip().lower()
        if mode != "auto":
            return mode
        if self.internal_service_token and self.internal_service_token.get_secret_value().strip():
            return "shared_secret"
        if get_settings().is_production:
            return "oidc"
        return "none"

    def service_url_map(self) -> Dict[str, str]:
        return {
            "security-dlp": self.security_dlp_url.strip().rstrip("/"),
            "static-analysis": self.static_analysis_url.strip().rstrip("/"),
            "review-orchestrator": self.review_orchestrator_url.strip().rstrip("/"),
            "storage-privacy": self.storage_privacy_url.strip().rstrip("/"),
            "analytics-rules": self.analytics_rules_url.strip().rstrip("/"),
            "integrations": self.integrations_url.strip().rstrip("/"),
            "autofix": self.autofix_url.strip().rstrip("/"),
            "tuning-adapters": self.tuning_adapters_url.strip().rstrip("/"),
            "billing-tax": self.billing_tax_url.strip().rstrip("/"),
            "monitoring-alerts": self.monitoring_alerts_url.strip().rstrip("/"),
            "public-site": self.public_site_url.strip().rstrip("/"),
            "admin-portal": self.admin_portal_url.strip().rstrip("/"),
        }

    def timeout_for(self, target_service: str) -> float:
        mapping = {
            "security-dlp": self.dlp_timeout_seconds,
            "static-analysis": self.static_analysis_timeout_seconds,
            "review-orchestrator": self.review_orchestrator_timeout_seconds,
            "storage-privacy": self.storage_timeout_seconds,
            "analytics-rules": self.analytics_timeout_seconds,
            "integrations": self.integrations_timeout_seconds,
            "autofix": self.autofix_timeout_seconds,
            "tuning-adapters": self.tuning_timeout_seconds,
            "billing-tax": self.billing_tax_timeout_seconds,
            "monitoring-alerts": self.monitoring_alerts_timeout_seconds,
            "public-site": self.public_site_timeout_seconds,
            "admin-portal": self.admin_portal_timeout_seconds,
        }
        return mapping.get(target_service, 15.0)

    def validate_internal_security(self) -> None:
        """Fail closed in production if internal auth or service transport is misconfigured."""
        mode = self.resolved_auth_mode()
        if mode not in ("oidc", "shared_secret", "none"):
            raise ValueError(
                f"Invalid INTERNAL_AUTH_MODE={self.internal_auth_mode!r}; expected auto/oidc/shared_secret/none."
            )
        token = (
            self.internal_service_token.get_secret_value().strip()
            if self.internal_service_token
            else ""
        )
        if mode == "shared_secret" and len(token) < 16:
            raise ValueError(
                "INTERNAL_SERVICE_TOKEN must be at least 16 characters when using shared_secret auth."
            )

        if get_settings().is_production:
            if mode == "none":
                raise ValueError(
                    "Production microservices cannot run with INTERNAL_AUTH_MODE=none."
                )
            for svc_name, raw_url in self.service_url_map().items():
                if not raw_url:
                    continue
                parsed = urlparse(raw_url)
                host = (parsed.hostname or "").lower()
                if parsed.scheme.lower() != "https" and host not in _LOOPBACK_HOSTS:
                    raise ValueError(
                        f"Production URL for {svc_name} must use https:// (got scheme={parsed.scheme!r})."
                    )


@lru_cache
def get_microservices_settings() -> MicroservicesSettings:
    return MicroservicesSettings()
