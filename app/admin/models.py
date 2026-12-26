"""PCI-safe Pydantic models for admin billing, subscriptions, alerts, and audit logs."""

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field, field_validator

# Reject any string containing a 13-19 digit sequence (potential raw card PAN)
_RAW_PAN_RE = re.compile(r"(?:\d[ -]?){13,19}")


def _reject_raw_pan(v: Optional[str]) -> Optional[str]:
    if v and _RAW_PAN_RE.search(v):
        raise ValueError("Raw card numbers (PAN) must never be stored; provide masked metadata.")
    return v


class SubscriptionStatus(str, Enum):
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


class SubscriptionCreateRequest(BaseModel):
    org_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    org_name: str = Field(..., min_length=1, max_length=120)
    plan_tier: str = Field(
        default="team_flat", pattern=r"^(community_byok|team_flat|enterprise_vpc)$"
    )
    status: SubscriptionStatus = SubscriptionStatus.ACTIVE
    monthly_amount_cents: int = Field(default=0, ge=0, le=100_000_000)
    currency: str = Field(default="USD", min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")
    seats: int = Field(default=5, ge=1, le=100_000)
    provider: str = Field(default="manual", pattern=r"^(stripe|razorpay|manual)$")
    external_subscription_id: Optional[str] = Field(default=None, max_length=128)
    masked_payment_method: Optional[str] = Field(default=None, max_length=64)
    current_period_end: Optional[datetime] = None

    @field_validator("masked_payment_method")
    @classmethod
    def check_masked_pm(cls, v: Optional[str]) -> Optional[str]:
        return _reject_raw_pan(v)


class SubscriptionRecord(BaseModel):
    subscription_id: str
    org_id: str
    org_name: str
    plan_tier: str
    status: SubscriptionStatus
    monthly_amount_cents: int
    currency: str = "USD"
    seats: int = 5
    provider: str = "manual"
    external_subscription_id: Optional[str] = None
    masked_payment_method: Optional[str] = None
    current_period_start: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    current_period_end: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SubscriptionStatusUpdateRequest(BaseModel):
    status: SubscriptionStatus


class PaymentCreateRequest(BaseModel):
    subscription_id: Optional[str] = Field(default=None, max_length=64)
    org_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    amount_cents: int = Field(..., ge=0, le=100_000_000)
    currency: str = Field(default="USD", min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")
    status: PaymentStatus
    provider: str = Field(default="manual", pattern=r"^(stripe|razorpay|manual)$")
    external_invoice_id: Optional[str] = Field(default=None, max_length=128)
    external_event_id: Optional[str] = Field(default=None, max_length=128)
    masked_payment_method: Optional[str] = Field(default=None, max_length=64)
    failure_reason: Optional[str] = Field(default=None, max_length=300)

    @field_validator("masked_payment_method", "failure_reason")
    @classmethod
    def check_no_pan(cls, v: Optional[str]) -> Optional[str]:
        return _reject_raw_pan(v)


class PaymentRecord(BaseModel):
    payment_id: str
    subscription_id: Optional[str] = None
    org_id: str
    amount_cents: int
    currency: str = "USD"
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
