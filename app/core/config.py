import logging
import re
from functools import lru_cache
from typing import List, Optional

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "24/7 Intelligent Code Reviewer"
    app_version: str = Field(default="1.0.0", alias="APP_VERSION")
    environment: str = Field(default="development", alias="ENVIRONMENT")
    port: int = Field(default=8080, alias="PORT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    debug: bool = False

    # GCP & Vertex / Gemini
    gemini_api_key: Optional[SecretStr] = Field(default=None, alias="GEMINI_API_KEY")
    allow_api_key_in_prod: bool = Field(default=False, alias="ALLOW_API_KEY_IN_PROD")
    gcp_project_id: str = Field(default="local-dev-project", alias="GCP_PROJECT_ID")
    gcp_location: str = Field(default="us-central1", alias="GCP_LOCATION")
    gemini_model: str = Field(default="gemini-4-neon", alias="GEMINI_MODEL")

    @field_validator("gemini_model")
    @classmethod
    def validate_gemini_model(cls, v: str) -> str:
        if v:
            name = v.split("/")[-1].lower().strip()
            valid_bases = (
                "gemini-4-neon",
                "gemini-4-carbon",
                "gemini-4-argon",
                "gemini-3.8-flash",
                "gemini-3.6-flash",
                "gemini-3.5-flash-lite",
                "gemini-2.5-pro",
                "gemini-2.5-flash",
            )
            if not any(
                re.fullmatch(
                    rf"{re.escape(base)}(?:-\d{{3}}|-preview(?:-\d{{2}}-\d{{2}})?)?",
                    name,
                )
                for base in valid_bases
            ):
                logger.warning(
                    "Unrecognized GEMINI_MODEL '%s'; falling back to 'gemini-4-neon'.", v
                )
                return "gemini-4-neon"
        return v

    gemini_temperature: float = Field(default=0.0, ge=0.0, le=2.0, alias="GEMINI_TEMPERATURE")
    gemini_seed: Optional[int] = Field(default=42, alias="GEMINI_SEED")
    gemini_max_output_tokens: int = Field(
        default=16384, ge=256, le=65536, alias="GEMINI_MAX_OUTPUT_TOKENS"
    )
    gemini_thinking_budget: Optional[int] = Field(
        default=4096,
        ge=0,
        alias="GEMINI_THINKING_BUDGET",
        description="Thinking token budget. Set 0 to disable extended reasoning for faster reviews.",
    )

    # Optional external LLM providers (fail-closed disabled in production unless explicitly opted in)
    openai_api_key: Optional[SecretStr] = Field(default=None, alias="OPENAI_API_KEY")
    allow_openai_in_prod: bool = Field(default=False, alias="ALLOW_OPENAI_IN_PROD")
    openai_reasoning_effort: str = Field(default="high", alias="OPENAI_REASONING_EFFORT")

    @field_validator("openai_reasoning_effort")
    @classmethod
    def validate_openai_reasoning_effort(cls, v: str) -> str:
        val = (v or "high").strip().lower()
        if val not in ("low", "medium", "high", "xhigh", "max"):
            logger.warning("Unrecognized OPENAI_REASONING_EFFORT '%s'; falling back to 'high'.", v)
            return "high"
        return val

    anthropic_api_key: Optional[SecretStr] = Field(default=None, alias="ANTHROPIC_API_KEY")
    allow_anthropic_in_prod: bool = Field(default=False, alias="ALLOW_ANTHROPIC_IN_PROD")
    anthropic_max_tokens: int = Field(
        default=16384, ge=1024, le=64000, alias="ANTHROPIC_MAX_TOKENS"
    )
    review_cache_enabled: bool = Field(default=True, alias="REVIEW_CACHE_ENABLED")
    review_cache_capacity: int = Field(default=512, ge=1, alias="REVIEW_CACHE_CAPACITY")

    # BigQuery datasets & tables
    bq_dataset_id: str = Field(default="code_reviewer_analytics", alias="BQ_DATASET_ID")
    bq_rules_table: str = Field(default="historical_rules", alias="BQ_RULES_TABLE")
    bq_reviews_table: str = Field(default="review_events", alias="BQ_REVIEWS_TABLE")
    analytics_pseudonym_key: Optional[SecretStr] = Field(
        default=None, alias="ANALYTICS_PSEUDONYM_KEY"
    )

    # Firestore collections
    firestore_collection_reviews: str = Field(
        default="reviews", alias="FIRESTORE_COLLECTION_REVIEWS"
    )
    firestore_collection_users: str = Field(default="users", alias="FIRESTORE_COLLECTION_USERS")
    firestore_collection_sessions: str = Field(
        default="sessions", alias="FIRESTORE_COLLECTION_SESSIONS"
    )

    # IAP Auth & RBAC
    iap_enabled: bool = Field(default=False, alias="IAP_ENABLED")
    iap_audience: Optional[str] = Field(default=None, alias="IAP_AUDIENCE")
    enable_mock_auth: bool = Field(default=False, alias="ENABLE_MOCK_AUTH")
    allowed_hosted_domains: List[str] = Field(default_factory=list, alias="ALLOWED_HOSTED_DOMAINS")
    admin_emails: List[str] = Field(default_factory=list, alias="ADMIN_EMAILS")
    reviewer_emails: List[str] = Field(default_factory=list, alias="REVIEWER_EMAILS")

    # Sanitization & Guardrails
    secret_scanning_enabled: bool = Field(default=True, alias="SECRET_SCANNING_ENABLED")
    pii_redaction_enabled: bool = Field(default=True, alias="PII_REDACTION_ENABLED")
    prompt_injection_defense_enabled: bool = Field(
        default=True, alias="PROMPT_INJECTION_DEFENSE_ENABLED"
    )
    entropy_threshold: float = Field(default=4.5, gt=0.0, le=8.0, alias="ENTROPY_THRESHOLD")

    # Limits & Data Retention
    max_request_body_bytes: int = Field(default=2_097_152, ge=1024, alias="MAX_REQUEST_BODY_BYTES")
    max_code_size_bytes: int = Field(default=500_000, ge=1, alias="MAX_CODE_SIZE_BYTES")
    max_code_lines: int = Field(default=5000, ge=1, alias="MAX_CODE_LINES")
    max_files_per_diff: int = Field(default=20, ge=1, le=200, alias="MAX_FILES_PER_DIFF")
    max_csv_upload_bytes: int = Field(default=1_048_576, ge=1, alias="MAX_CSV_UPLOAD_BYTES")
    rate_limit_per_minute: int = Field(default=60, ge=1, alias="RATE_LIMIT_PER_MINUTE")
    rate_limit_max_keys: int = Field(default=10_000, ge=1, alias="RATE_LIMIT_MAX_KEYS")
    public_rate_limit_per_minute: int = Field(
        default=60, ge=1, alias="PUBLIC_RATE_LIMIT_PER_MINUTE"
    )
    auth_rate_limit_per_minute: int = Field(default=15, ge=1, alias="AUTH_RATE_LIMIT_PER_MINUTE")
    trust_proxy_headers: bool = Field(default=False, alias="TRUST_PROXY_HEADERS")
    trusted_proxy_hops: int = Field(default=1, ge=1, le=5, alias="TRUSTED_PROXY_HOPS")
    captcha_required: bool = Field(default=False, alias="CAPTCHA_REQUIRED")
    captcha_provider: str = Field(default="turnstile", alias="CAPTCHA_PROVIDER")
    captcha_secret_key: Optional[SecretStr] = Field(default=None, alias="CAPTCHA_SECRET_KEY")
    review_retention_days: int = Field(default=90, ge=1, alias="REVIEW_RETENTION_DAYS")
    telemetry_retention_days: int = Field(default=365, ge=1, alias="TELEMETRY_RETENTION_DAYS")

    # Strict same-origin default; explicitly list trusted origins in production
    allowed_cors_origins: List[str] = Field(default_factory=list, alias="ALLOWED_CORS_ORIGINS")

    # Native GitHub App Integration (fail-closed disabled by default)
    github_app_enabled: bool = Field(default=False, alias="GITHUB_APP_ENABLED")
    github_app_id: Optional[str] = Field(default=None, alias="GITHUB_APP_ID")
    github_app_private_key_pem: Optional[SecretStr] = Field(
        default=None, alias="GITHUB_APP_PRIVATE_KEY_PEM"
    )
    github_webhook_secret: Optional[SecretStr] = Field(default=None, alias="GITHUB_WEBHOOK_SECRET")
    github_api_base_url: str = Field(default="https://api.github.com", alias="GITHUB_API_BASE_URL")
    github_allowed_hosts: List[str] = Field(
        default_factory=lambda: ["api.github.com"], alias="GITHUB_ALLOWED_HOSTS"
    )
    github_allowed_repos: List[str] = Field(default_factory=list, alias="GITHUB_ALLOWED_REPOS")

    # Native GitLab Integration (fail-closed disabled by default)
    gitlab_integration_enabled: bool = Field(default=False, alias="GITLAB_INTEGRATION_ENABLED")
    gitlab_access_token: Optional[SecretStr] = Field(default=None, alias="GITLAB_ACCESS_TOKEN")
    gitlab_webhook_secret: Optional[SecretStr] = Field(default=None, alias="GITLAB_WEBHOOK_SECRET")
    gitlab_api_base_url: str = Field(
        default="https://gitlab.com/api/v4", alias="GITLAB_API_BASE_URL"
    )
    gitlab_allowed_hosts: List[str] = Field(
        default_factory=lambda: ["gitlab.com"], alias="GITLAB_ALLOWED_HOSTS"
    )
    gitlab_allowed_projects: List[str] = Field(
        default_factory=list, alias="GITLAB_ALLOWED_PROJECTS"
    )

    # Native Bitbucket Cloud & Azure DevOps Integrations (fail-closed disabled by default)
    bitbucket_integration_enabled: bool = Field(
        default=False, alias="BITBUCKET_INTEGRATION_ENABLED"
    )
    bitbucket_webhook_secret: Optional[SecretStr] = Field(
        default=None, alias="BITBUCKET_WEBHOOK_SECRET"
    )
    azure_devops_integration_enabled: bool = Field(
        default=False, alias="AZURE_DEVOPS_INTEGRATION_ENABLED"
    )
    azure_devops_webhook_secret: Optional[SecretStr] = Field(
        default=None, alias="AZURE_DEVOPS_WEBHOOK_SECRET"
    )

    # Agentic Auto-PRs (strictly opt-in & human-gated; never auto-merges)
    auto_pr_enabled: bool = Field(default=False, alias="AUTO_PR_ENABLED")
    auto_pr_max_files: int = Field(default=10, ge=1, le=50, alias="AUTO_PR_MAX_FILES")
    auto_pr_max_patch_bytes: int = Field(
        default=200_000, ge=1024, le=1_000_000, alias="AUTO_PR_MAX_PATCH_BYTES"
    )
    auto_pr_branch_prefix: str = Field(default="codeclap/fix", alias="AUTO_PR_BRANCH_PREFIX")

    # Vertex AI Model Garden Enterprise Adapter Tuning (opt-in, admin-gated)
    vertex_tuning_enabled: bool = Field(default=False, alias="VERTEX_TUNING_ENABLED")
    vertex_tuning_gcs_bucket: Optional[str] = Field(default=None, alias="VERTEX_TUNING_GCS_BUCKET")
    vertex_tuning_max_examples: int = Field(
        default=5000, ge=10, le=50_000, alias="VERTEX_TUNING_MAX_EXAMPLES"
    )
    vertex_adapter_min_precision: float = Field(
        default=0.80, ge=0.0, le=1.0, alias="VERTEX_ADAPTER_MIN_PRECISION"
    )
    vertex_adapter_min_recall: float = Field(
        default=0.75, ge=0.0, le=1.0, alias="VERTEX_ADAPTER_MIN_RECALL"
    )
    vertex_adapter_min_schema_validity: float = Field(
        default=0.98, ge=0.0, le=1.0, alias="VERTEX_ADAPTER_MIN_SCHEMA_VALIDITY"
    )
    vertex_adapter_max_latency_ms: float = Field(
        default=5000.0, gt=0.0, alias="VERTEX_ADAPTER_MAX_LATENCY_MS"
    )

    # Admin Portal, Billing & 24x7 Alerting (PCI-safe metadata only; fail-closed webhooks)
    billing_seller_country: str = Field(
        default="US", min_length=2, max_length=2, alias="BILLING_SELLER_COUNTRY"
    )
    trust_geo_headers: bool = Field(default=False, alias="TRUST_GEO_HEADERS")
    default_geo_country: str = Field(
        default="US", min_length=2, max_length=2, alias="DEFAULT_GEO_COUNTRY"
    )
    geo_price_protection_mode: str = Field(
        default="highest_of_geo_and_billing", alias="GEO_PRICE_PROTECTION_MODE"
    )
    regional_pricing_overrides_json: Optional[str] = Field(
        default=None, alias="REGIONAL_PRICING_OVERRIDES_JSON"
    )

    @field_validator("default_geo_country")
    @classmethod
    def validate_default_geo_country(cls, v: str) -> str:
        code = (v or "US").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            logger.warning("Invalid DEFAULT_GEO_COUNTRY '%s'; falling back to 'US'.", v)
            return "US"
        return code

    @field_validator("geo_price_protection_mode")
    @classmethod
    def validate_geo_price_protection_mode(cls, v: str) -> str:
        mode = (v or "highest_of_geo_and_billing").strip().lower()
        if mode not in ("highest_of_geo_and_billing", "strict_match"):
            logger.warning(
                "Unrecognized GEO_PRICE_PROTECTION_MODE '%s'; falling back to 'highest_of_geo_and_billing'.",
                v,
            )
            return "highest_of_geo_and_billing"
        return mode

    payments_enabled: bool = Field(default=False, alias="PAYMENTS_ENABLED")
    live_fx_enabled: bool = Field(default=True, alias="LIVE_FX_ENABLED")
    fx_cache_ttl_seconds: int = Field(default=3600, ge=60, le=86400, alias="FX_CACHE_TTL_SECONDS")
    fx_last_known_path: str = Field(default="data/fx_last_known.json", alias="FX_LAST_KNOWN_PATH")
    quality_eval_enabled: bool = Field(default=True, alias="QUALITY_EVAL_ENABLED")
    quality_eval_timezone: str = Field(default="Asia/Kolkata", alias="QUALITY_EVAL_TIMEZONE")
    quality_scores_path: str = Field(
        default="data/quality_scores.json", alias="QUALITY_SCORES_PATH"
    )
    quality_history_path: str = Field(
        default="data/quality_scores_history.json", alias="QUALITY_HISTORY_PATH"
    )
    pr_outcomes_path: str = Field(default="data/pr_outcomes.json", alias="PR_OUTCOMES_PATH")
    pr_eval_min_samples: int = Field(default=20, ge=1, le=1000, alias="PR_EVAL_MIN_SAMPLES")
    quality_eval_include_llm: bool = Field(default=False, alias="QUALITY_EVAL_INCLUDE_LLM")
    stripe_webhook_secret: Optional[SecretStr] = Field(default=None, alias="STRIPE_WEBHOOK_SECRET")
    smtp_host: Optional[str] = Field(default=None, alias="SMTP_HOST")
    smtp_port: int = Field(default=587, ge=1, le=65535, alias="SMTP_PORT")
    smtp_username: Optional[str] = Field(default=None, alias="SMTP_USERNAME")
    smtp_password: Optional[SecretStr] = Field(default=None, alias="SMTP_PASSWORD")
    smtp_from_email: str = Field(default="no-reply@codeclap.dev", alias="SMTP_FROM_EMAIL")
    smtp_use_tls: bool = Field(default=True, alias="SMTP_USE_TLS")
    payment_email_webhook_url: Optional[SecretStr] = Field(
        default=None, alias="PAYMENT_EMAIL_WEBHOOK_URL"
    )
    payment_email_allowed_hosts: List[str] = Field(
        default_factory=lambda: ["api.resend.com", "api.sendgrid.com", "api.postmarkapp.com"],
        alias="PAYMENT_EMAIL_ALLOWED_HOSTS",
    )
    public_app_url: Optional[str] = Field(default=None, alias="PUBLIC_APP_URL")
    admin_alert_webhook_url: Optional[SecretStr] = Field(
        default=None, alias="ADMIN_ALERT_WEBHOOK_URL"
    )
    admin_alert_allowed_hosts: List[str] = Field(
        default_factory=lambda: ["hooks.slack.com", "chat.googleapis.com"],
        alias="ADMIN_ALERT_ALLOWED_HOSTS",
    )
    admin_alert_error_rate_pct: float = Field(
        default=5.0, gt=0.0, le=100.0, alias="ADMIN_ALERT_ERROR_RATE_PCT"
    )
    admin_alert_p95_latency_ms: float = Field(
        default=2000.0, gt=0.0, alias="ADMIN_ALERT_P95_LATENCY_MS"
    )
    admin_alert_cooldown_seconds: int = Field(
        default=300, ge=10, le=86_400, alias="ADMIN_ALERT_COOLDOWN_SECONDS"
    )
    admin_monitor_interval_seconds: int = Field(
        default=30, ge=5, le=3600, alias="ADMIN_MONITOR_INTERVAL_SECONDS"
    )
    admin_monitor_enabled: bool = Field(default=False, alias="ADMIN_MONITOR_ENABLED")
    admin_bootstrap_email: Optional[str] = Field(default=None, alias="ADMIN_BOOTSTRAP_EMAIL")
    admin_bootstrap_phone: Optional[str] = Field(default=None, alias="ADMIN_BOOTSTRAP_PHONE")
    admin_bootstrap_password: Optional[SecretStr] = Field(
        default=None, alias="ADMIN_BOOTSTRAP_PASSWORD"
    )
    admin_bootstrap_must_change_password: bool = Field(
        default=True, alias="ADMIN_BOOTSTRAP_MUST_CHANGE_PASSWORD"
    )
    admin_password_max_age_days: int = Field(
        default=45, ge=1, le=365, alias="ADMIN_PASSWORD_MAX_AGE_DAYS"
    )
    admin_otp_webhook_url: Optional[SecretStr] = Field(default=None, alias="ADMIN_OTP_WEBHOOK_URL")
    admin_otp_debug_log: bool = Field(default=False, alias="ADMIN_OTP_DEBUG_LOG")
    admin_session_ttl_seconds: int = Field(
        default=28_800, ge=300, le=86_400, alias="ADMIN_SESSION_TTL_SECONDS"
    )
    user_session_ttl_seconds: int = Field(
        default=604_800, ge=300, le=2_592_000, alias="USER_SESSION_TTL_SECONDS"
    )
    subscription_enforcement_enabled: bool = Field(
        default=False, alias="SUBSCRIPTION_ENFORCEMENT_ENABLED"
    )

    # Customer OAuth 2.0 / OIDC Social Auth (GitHub, Google/Gmail, Apple; fail-closed unconfigured)
    oauth_public_base_url: str = Field(
        default="http://127.0.0.1:8080", alias="OAUTH_PUBLIC_BASE_URL"
    )
    github_oauth_client_id: Optional[str] = Field(default=None, alias="GITHUB_OAUTH_CLIENT_ID")
    github_oauth_client_secret: Optional[SecretStr] = Field(
        default=None, alias="GITHUB_OAUTH_CLIENT_SECRET"
    )
    google_oauth_client_id: Optional[str] = Field(default=None, alias="GOOGLE_OAUTH_CLIENT_ID")
    google_oauth_client_secret: Optional[SecretStr] = Field(
        default=None, alias="GOOGLE_OAUTH_CLIENT_SECRET"
    )
    apple_oauth_client_id: Optional[str] = Field(default=None, alias="APPLE_OAUTH_CLIENT_ID")
    apple_oauth_team_id: Optional[str] = Field(default=None, alias="APPLE_OAUTH_TEAM_ID")
    apple_oauth_key_id: Optional[str] = Field(default=None, alias="APPLE_OAUTH_KEY_ID")
    apple_oauth_private_key: Optional[SecretStr] = Field(
        default=None, alias="APPLE_OAUTH_PRIVATE_KEY"
    )

    @property
    def is_local_env(self) -> bool:
        return self.environment.strip().lower() in ("development", "test", "testing")

    @property
    def is_production(self) -> bool:
        return not self.is_local_env

    def validate_production_security(self) -> None:
        """Fail closed if insecure defaults are present outside development/test."""
        if not self.is_production:
            return

        errors: List[str] = []
        if not self.iap_enabled:
            errors.append("IAP_ENABLED must be true in production/staging.")
        if not self.iap_audience or not self.iap_audience.strip():
            errors.append("IAP_AUDIENCE must be configured in production/staging.")
        if self.enable_mock_auth:
            errors.append("ENABLE_MOCK_AUTH must be false in production/staging.")
        for raw_origin in self.allowed_cors_origins:
            origin = raw_origin.strip()
            if origin == "*":
                errors.append("ALLOWED_CORS_ORIGINS must not contain '*' in production/staging.")
            elif origin.lower() == "null":
                errors.append("ALLOWED_CORS_ORIGINS must not contain 'null' in production/staging.")
            elif origin.lower().startswith("http://"):
                errors.append(
                    f"ALLOWED_CORS_ORIGINS must use https:// in production/staging (got '{origin}')."
                )
            elif not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", origin):
                errors.append(
                    f"ALLOWED_CORS_ORIGINS entry must be an exact https:// origin without path/query (got '{origin}')."
                )
        if self.max_code_size_bytes > self.max_request_body_bytes:
            errors.append("MAX_CODE_SIZE_BYTES must not exceed MAX_REQUEST_BODY_BYTES.")
        if any(e.strip().lower() == "admin@company.com" for e in self.admin_emails):
            errors.append(
                "ADMIN_EMAILS must not contain placeholder 'admin@company.com' in production/staging."
            )
        if not self.secret_scanning_enabled:
            errors.append("SECRET_SCANNING_ENABLED must remain true in production/staging.")
        if not self.pii_redaction_enabled:
            errors.append("PII_REDACTION_ENABLED must remain true in production/staging.")
        if not self.prompt_injection_defense_enabled:
            errors.append(
                "PROMPT_INJECTION_DEFENSE_ENABLED must remain true in production/staging."
            )
        if not self.allowed_hosted_domains:
            logger.warning(
                "ALLOWED_HOSTED_DOMAINS is empty in production; relying solely on IAP IAM policy."
            )
        if self.debug:
            errors.append("debug must be false in production/staging.")
        if self.gemini_api_key and not self.allow_api_key_in_prod:
            errors.append(
                "GEMINI_API_KEY is forbidden in production without ALLOW_API_KEY_IN_PROD=true; use Vertex AI IAM."
            )
        if self.openai_api_key and not self.allow_openai_in_prod:
            errors.append(
                "OPENAI_API_KEY is forbidden in production without ALLOW_OPENAI_IN_PROD=true."
            )
        if self.anthropic_api_key and not self.allow_anthropic_in_prod:
            errors.append(
                "ANTHROPIC_API_KEY is forbidden in production without ALLOW_ANTHROPIC_IN_PROD=true."
            )
        if not (
            self.analytics_pseudonym_key and self.analytics_pseudonym_key.get_secret_value().strip()
        ):
            errors.append(
                "ANALYTICS_PSEUDONYM_KEY must be configured in production/staging for keyed HMAC pseudonymization."
            )
        any_oauth = any(
            (
                self.github_oauth_client_id,
                self.google_oauth_client_id,
                self.apple_oauth_client_id,
            )
        )
        if any_oauth and not re.fullmatch(
            r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?",
            (self.oauth_public_base_url or "").rstrip("/"),
        ):
            errors.append(
                "OAUTH_PUBLIC_BASE_URL must be an exact https:// origin when OAuth providers are enabled in production/staging."
            )

        if errors:
            raise RuntimeError(
                "Insecure production configuration detected:\n- " + "\n- ".join(errors)
            )


@lru_cache
def get_settings() -> Settings:
    return Settings()
