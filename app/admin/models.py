"""PCI-safe Pydantic models for admin billing, country-based taxes, alerts, and audit logs."""

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from app.admin.tax import get_country_tax_profile, normalize_country_code, validate_tax_id
from app.core.pricing import is_payment_method_allowed_for_country

_MEMBER_EMAIL_RE = re.compile(r"^[^@\s\r\n]{1,64}@[^@\s\r\n]+\.[^@\s\r\n]{2,}$")

# Reject any string containing a 13-19 digit sequence (potential raw card PAN)
_RAW_PAN_RE = re.compile(r"(?:\d[ -]?){13,19}")


def _reject_raw_pan(v: Optional[str]) -> Optional[str]:
    if v and _RAW_PAN_RE.search(v):
        raise ValueError("Raw card numbers (PAN) must never be stored; provide masked metadata.")
    return v


class SubscriptionStatus(str, Enum):
    PENDING_PAYMENT = "pending_payment"
    TRIALING = "trialing"
    ACTIVE = "active"
    PAST_DUE = "past_due"
    CANCELED = "canceled"
    EXPIRED = "expired"


class PaymentStatus(str, Enum):
    SUCCEEDED = "succeeded"
    PENDING = "pending"
    FAILED = "failed"
    REFUNDED = "refunded"


class AlertSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    ACTIVE = "active"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class TaxQuoteRequest(BaseModel):
    country_code: str = Field(..., min_length=2, max_length=2)
    subtotal_minor: int = Field(..., ge=0, le=100_000_000)
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False
    tax_rate_override_bps: Optional[int] = Field(default=None, ge=0, le=5000)

    @field_validator("country_code")
    @classmethod
    def check_country(cls, v: str) -> str:
        return normalize_country_code(v)

    @field_validator("customer_tax_id")
    @classmethod
    def check_tax_id(cls, v: Optional[str]) -> Optional[str]:
        return validate_tax_id(v)


class SubscriptionCreateRequest(BaseModel):
    org_id: Optional[str] = Field(
        default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    )
    org_name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    plan_tier: str = Field(default="individual", pattern=r"^(individual|business)$")
    status: SubscriptionStatus = SubscriptionStatus.ACTIVE
    country_code: str = Field(default="US", min_length=2, max_length=2)
    monthly_amount_cents: int = Field(default=0, ge=0, le=100_000_000)
    currency: Optional[str] = Field(default=None, min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False
    tax_rate_override_bps: Optional[int] = Field(default=None, ge=0, le=5000)
    seats: int = Field(default=1, ge=1, le=1000)
    provider: str = Field(default="manual", pattern=r"^(stripe|razorpay|manual)$")
    platform: str = Field(default="both", pattern=r"^(web|macos|windows|both)$")
    billing_cycle: str = Field(default="monthly", pattern=r"^(monthly|annual)$")
    owner_user_id: Optional[str] = Field(default=None, max_length=64)
    external_subscription_id: Optional[str] = Field(default=None, max_length=128)
    masked_payment_method: Optional[str] = Field(default=None, max_length=64)
    card_brand: Optional[str] = Field(
        default=None, pattern=r"^(visa|mastercard|amex|jcb|diners|rupay|upi)$"
    )
    card_last4: Optional[str] = Field(default=None, pattern=r"^\d{4}$")
    trial_days: int = Field(default=0, ge=0, le=30)
    trial_start_at: Optional[datetime] = None
    trial_ends_at: Optional[datetime] = None
    next_charge_at: Optional[datetime] = None
    auto_renew: bool = True
    current_period_end: Optional[datetime] = None

    @field_validator("org_id", "org_name", mode="before")
    @classmethod
    def blank_org_to_none(cls, v: Any) -> Any:
        if isinstance(v, str) and not v.strip():
            return None
        return v.strip() if isinstance(v, str) else v

    @field_validator("country_code")
    @classmethod
    def check_country(cls, v: str) -> str:
        return normalize_country_code(v)

    @field_validator("masked_payment_method")
    @classmethod
    def check_masked_pm(cls, v: Optional[str]) -> Optional[str]:
        return _reject_raw_pan(v)

    @field_validator("customer_tax_id")
    @classmethod
    def check_tax_id(cls, v: Optional[str]) -> Optional[str]:
        return validate_tax_id(v)

    @model_validator(mode="after")
    def sync_country_currency(self) -> "SubscriptionCreateRequest":
        if self.plan_tier == "business":
            if not self.org_id or not self.org_name:
                raise ValueError(
                    "Organization ID and Organization Name are required for Business subscriptions."
                )
        profile = get_country_tax_profile(self.country_code)
        if self.currency is None:
            self.currency = profile.currency
        elif self.currency.upper() != profile.currency:
            raise ValueError(
                f"Currency '{self.currency}' does not match country '{self.country_code}' "
                f"(expected '{profile.currency}')."
            )
        if self.card_brand and not is_payment_method_allowed_for_country(
            self.card_brand, self.country_code
        ):
            raise ValueError(
                f"Payment method '{self.card_brand}' is only available in India and UPI-enabled countries."
            )
        return self


class SubscriptionRecord(BaseModel):
    subscription_id: str
    org_id: str
    org_name: str
    plan_tier: str
    status: SubscriptionStatus
    country_code: str = "US"
    monthly_amount_cents: int
    subtotal_minor: int = 0
    currency: str = "USD"
    minor_unit_exponent: int = 2
    tax_name: str = "Sales Tax"
    tax_rate_bps: int = 0
    tax_rate_pct: float = 0.0
    tax_amount_minor: int = 0
    total_with_tax_minor: int = 0
    reverse_charge_applied: bool = False
    customer_tax_id: Optional[str] = None
    is_b2b: bool = False
    tax_note: Optional[str] = None
    seats: int = 1
    max_member_users: int = 0
    members_count: int = 0
    provider: str = "manual"
    platform: str = "both"
    billing_cycle: str = "monthly"
    owner_user_id: Optional[str] = None
    external_subscription_id: Optional[str] = None
    masked_payment_method: Optional[str] = None
    card_brand: Optional[str] = None
    card_last4: Optional[str] = None
    trial_days: int = 0
    trial_start_at: Optional[datetime] = None
    trial_ends_at: Optional[datetime] = None
    next_charge_at: Optional[datetime] = None
    payment_attempts: int = 0
    max_payment_attempts: int = 3
    last_payment_attempt_at: Optional[datetime] = None
    last_payment_failure_reason: Optional[str] = None
    cancellation_reason: Optional[str] = None
    dunning_retry_schedule_hours: List[int] = Field(default_factory=lambda: [8, 24, 48])
    auto_renew: bool = True
    cancel_at_period_end: bool = False
    canceled_at: Optional[datetime] = None
    payment_confirmed: bool = False
    payment_confirmed_at: Optional[datetime] = None
    payment_confirmation_event_id: Optional[str] = None
    payment_confirmation_invoice_id: Optional[str] = None
    payment_confirmation_provider: Optional[str] = None
    confirmation_email_sent_at: Optional[datetime] = None
    current_period_start: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    current_period_end: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SubscriptionStatusUpdateRequest(BaseModel):
    status: SubscriptionStatus


class SubscriptionMemberCreateRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    display_name: Optional[str] = Field(default=None, max_length=80)

    @field_validator("email")
    @classmethod
    def check_member_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not _MEMBER_EMAIL_RE.fullmatch(cleaned):
            raise ValueError("Provide a valid user email address.")
        return cleaned

    @field_validator("display_name")
    @classmethod
    def check_display_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = _reject_raw_pan(v.strip())
        return cleaned or None


class SubscriptionMemberRecord(BaseModel):
    member_id: str
    subscription_id: str
    email: str
    display_name: Optional[str] = None
    role: str = "member"
    added_by_user_id: str
    added_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PaymentCreateRequest(BaseModel):
    subscription_id: Optional[str] = Field(default=None, max_length=64)
    org_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    country_code: str = Field(default="US", min_length=2, max_length=2)
    amount_cents: int = Field(..., ge=0, le=100_000_000)
    currency: Optional[str] = Field(default=None, min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")
    customer_tax_id: Optional[str] = Field(default=None, max_length=32)
    is_b2b: bool = False
    tax_rate_override_bps: Optional[int] = Field(default=None, ge=0, le=5000)
    tax_inclusive: bool = False
    override_tax_amount_minor: Optional[int] = Field(default=None, ge=0, le=100_000_000)
    status: PaymentStatus
    provider: str = Field(default="manual", pattern=r"^(stripe|razorpay|manual)$")
    external_invoice_id: Optional[str] = Field(default=None, max_length=128)
    external_event_id: Optional[str] = Field(default=None, max_length=128)
    masked_payment_method: Optional[str] = Field(default=None, max_length=64)
    failure_reason: Optional[str] = Field(default=None, max_length=300)

    @field_validator("country_code")
    @classmethod
    def check_country(cls, v: str) -> str:
        return normalize_country_code(v)

    @field_validator("masked_payment_method", "failure_reason")
    @classmethod
    def check_no_pan(cls, v: Optional[str]) -> Optional[str]:
        return _reject_raw_pan(v)

    @field_validator("customer_tax_id")
    @classmethod
    def check_tax_id(cls, v: Optional[str]) -> Optional[str]:
        return validate_tax_id(v)

    @model_validator(mode="after")
    def sync_country_currency(self) -> "PaymentCreateRequest":
        profile = get_country_tax_profile(self.country_code)
        if self.currency is None:
            self.currency = profile.currency
        elif self.currency.upper() != profile.currency:
            raise ValueError(
                f"Currency '{self.currency}' does not match country '{self.country_code}' "
                f"(expected '{profile.currency}')."
            )
        return self


class PaymentRecord(BaseModel):
    payment_id: str
    subscription_id: Optional[str] = None
    org_id: str
    country_code: str = "US"
    amount_cents: int
    subtotal_minor: int = 0
    currency: str = "USD"
    minor_unit_exponent: int = 2
    tax_name: str = "Sales Tax"
    tax_rate_bps: int = 0
    tax_rate_pct: float = 0.0
    tax_amount_minor: int = 0
    total_minor: int = 0
    reverse_charge_applied: bool = False
    customer_tax_id: Optional[str] = None
    tax_note: Optional[str] = None
    status: PaymentStatus
    provider: str = "manual"
    external_invoice_id: Optional[str] = None
    external_event_id: Optional[str] = None
    masked_payment_method: Optional[str] = None
    failure_reason: Optional[str] = None
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AlertRecord(BaseModel):
    alert_id: str
    alert_key: str
    category: str  # performance | billing | security | infra
    severity: AlertSeverity
    status: AlertStatus = AlertStatus.ACTIVE
    title: str
    message: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    acknowledged_by: Optional[str] = None
    resolved_at: Optional[datetime] = None


class AdminAuditEntry(BaseModel):
    audit_id: str
    actor_user_id: str
    actor_email: str
    action: str
    target: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
