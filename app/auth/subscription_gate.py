"""Server-side fail-closed sign-in and active-subscription enforcement gate.

Used across CodeClap service routers whenever `SUBSCRIPTION_ENFORCEMENT_ENABLED=true`.
Never trusts client-side flags, downloaded ZIP files, or unverified emails as entitlement proof.
"""

import hmac
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Request, status

from app.admin.models import SubscriptionRecord, SubscriptionStatus
from app.admin.store import AdminOperationsStore, get_admin_store
from app.admin.user_auth import (
    USER_CSRF_HEADER,
    USER_SESSION_COOKIE,
    CustomerPublic,
    get_customer_auth_store,
)
from app.core.config import get_settings

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def is_subscription_entitled(sub: SubscriptionRecord, *, now: Optional[datetime] = None) -> bool:
    """Returns True ONLY after payment gateway confirmation and within the valid window."""
    if not sub.payment_confirmed:
        return False
    if sub.status == SubscriptionStatus.PENDING_PAYMENT:
        return False
    eval_now = now or datetime.now(timezone.utc)
    if sub.status == SubscriptionStatus.ACTIVE:
        end_dt = _ensure_utc(sub.current_period_end)
        return end_dt is None or end_dt > eval_now
    if sub.status == SubscriptionStatus.TRIALING and sub.trial_days > 0:
        end_dt = _ensure_utc(sub.trial_ends_at)
        return end_dt is None or end_dt > eval_now
    return False


def _eligible_member_email(user: CustomerPublic) -> Optional[str]:
    if not user.email:
        return None
    if get_settings().is_production and not user.email_verified:
        return None
    return user.email.strip().lower()


def _extract_bearer(request: Request) -> str:
    hdr = request.headers.get("authorization", "")
    if hdr.lower().startswith("bearer "):
        return hdr[7:].strip()
    return ""


def get_subscription_access_state(
    user: CustomerPublic, store: AdminOperationsStore
) -> Dict[str, Any]:
    """Evaluates live access, expiration status, and notification copy for a signed-in user."""
    now = datetime.now(timezone.utc)
    store.expire_ended_subscriptions(now=now)
    mine: List[SubscriptionRecord] = [
        s for s in store.list_subscriptions() if s.owner_user_id == user.user_id
    ]
    mine_ids = {s.subscription_id for s in mine}
    member_email = _eligible_member_email(user)
    shared: List[SubscriptionRecord] = (
        [
            s
            for s in store.list_member_subscriptions(member_email)
            if s.subscription_id not in mine_ids and is_subscription_entitled(s, now=now)
        ]
        if member_email
        else []
    )
    entitled_owned = [s for s in mine if is_subscription_entitled(s, now=now)]
    entitled_all = entitled_owned + shared
    if entitled_all:
        primary = entitled_all[0]
        end_dt = _ensure_utc(
            primary.trial_ends_at
            if primary.status == SubscriptionStatus.TRIALING
            else primary.current_period_end
        )
        notification: Optional[str] = None
        severity = "none"
        if primary.cancel_at_period_end and primary.status == SubscriptionStatus.ACTIVE:
            date_label = end_dt.date().isoformat() if end_dt else "the end of the current period"
            notification = (
                "Subscription canceled — charged billing periods are non-refundable "
                "(except where required by law). Full access continues until "
                f"{date_label}. Resubscribe anytime to avoid interruption."
            )
            severity = "warning"
        return {
            "has_access": True,
            "code": "ACTIVE",
            "status": primary.status.value,
            "subscription_id": primary.subscription_id,
            "access_until": end_dt.isoformat() if end_dt else None,
            "ended_at": None,
            "notification_message": notification,
            "notification_severity": severity,
        }

    if mine:
        pending = next(
            (
                s
                for s in mine
                if s.status == SubscriptionStatus.PENDING_PAYMENT
                or (
                    not s.payment_confirmed
                    and s.status in (SubscriptionStatus.ACTIVE, SubscriptionStatus.TRIALING)
                )
            ),
            None,
        )
        if pending is not None:
            return {
                "has_access": False,
                "code": "PAYMENT_PENDING",
                "status": pending.status.value,
                "subscription_id": pending.subscription_id,
                "access_until": None,
                "ended_at": None,
                "notification_message": (
                    "Waiting for payment gateway confirmation. Complete CodeClap code reviewer "
                    "access and software downloads will unlock immediately once your payment is "
                    "confirmed, and we will send you a confirmation email."
                ),
                "notification_severity": "warning",
            }
        latest = mine[0]
        end_dt = _ensure_utc(
            latest.current_period_end or latest.trial_ends_at or latest.canceled_at
        )
        date_label = end_dt.date().isoformat() if end_dt else ""
        msg = (
            f"Your CodeClap subscription ended on {date_label}. "
            "Subscribe again to continue using CodeClap services."
            if date_label
            else "Your CodeClap subscription has ended. Subscribe again to continue using CodeClap services."
        )
        return {
            "has_access": False,
            "code": "SUBSCRIPTION_EXPIRED",
            "status": latest.status.value,
            "subscription_id": latest.subscription_id,
            "access_until": None,
            "ended_at": end_dt.isoformat() if end_dt else None,
            "notification_message": msg,
            "notification_severity": "error",
        }

    return {
        "has_access": False,
        "code": "SUBSCRIPTION_REQUIRED",
        "status": "none",
        "subscription_id": None,
        "access_until": None,
        "ended_at": None,
        "notification_message": (
            "An active CodeClap subscription is required to use CodeClap services. "
            "Start your 7-day free trial or subscribe to continue."
        ),
        "notification_severity": "warning",
    }


async def require_active_subscription(request: Request) -> Optional[CustomerPublic]:
    """Fail-closed guard requiring sign-in AND an active subscription when enforced."""
    settings = get_settings()
    if not settings.subscription_enforcement_enabled:
        return None

    auth_store = get_customer_auth_store()
    bearer = _extract_bearer(request)
    used_cookie = False
    raw_token = bearer
    if not raw_token:
        raw_token = request.cookies.get(USER_SESSION_COOKIE, "")
        used_cookie = bool(raw_token)

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "SIGN_IN_REQUIRED",
                "message": "Please sign in with your CodeClap account to use this service.",
                "sign_in_url": "/site?auth=signin",
            },
        )

    sess = auth_store.get_session(raw_token)
    if sess is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "SIGN_IN_REQUIRED",
                "message": "Your session expired or was revoked. Please sign in again.",
                "sign_in_url": "/site?auth=signin",
            },
        )

    user, csrf = sess
    if used_cookie and request.method.upper() in _MUTATING_METHODS:
        provided = request.headers.get(USER_CSRF_HEADER, "")
        if not provided or not hmac.compare_digest(csrf, provided):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing or invalid CSRF token.",
            )

    access = get_subscription_access_state(user, get_admin_store())
    if not access["has_access"]:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail={
                "code": access["code"],
                "status": access["status"],
                "ended_at": access["ended_at"],
                "message": access["notification_message"],
                "subscribe_url": "/site#pricing",
                "account_url": "/site#account",
            },
        )

    state = getattr(request, "state", None)
    if state is not None:
        try:
            state.customer_user_id = user.user_id
            state.subscription_id = access["subscription_id"]
        except Exception:
            pass
    return user
