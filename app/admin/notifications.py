"""Transactional email notifications for gateway-confirmed subscriptions.

Security guarantees:
- Strictly strips CR/LF characters from headers, recipients, and dynamic text (anti-CRLF).
- Escapes every dynamic value in HTML bodies (`html.escape`) to prevent HTML/XSS injection.
- Validates email format before dispatch and masks addresses in logs & audit history.
- Enforces SSRF-safe HTTPS allowlist for webhook email delivery (`PAYMENT_EMAIL_WEBHOOK_URL`).
- Never includes raw card data, passwords, session tokens, or secrets.
"""

import asyncio
import html
import logging
import re
import smtplib
import ssl
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Deque, Dict, List, Optional

import httpx

from app.admin.alerts import _is_safe_alert_webhook_url
from app.admin.models import SubscriptionRecord
from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[^@\s\r\n]{1,64}@[^@\s\r\n]+\.[^@\s\r\n]{2,}$")


def _clean_line(val: Optional[str], max_len: int = 200) -> str:
    if not val:
        return ""
    cleaned = str(val).replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:max_len]


def _mask_email(raw_email: str) -> str:
    if "@" not in raw_email:
        return "***"
    local, domain = raw_email.split("@", 1)
    if len(local) <= 2:
        return f"{local[:1]}***@{domain}"
    return f"{local[:2]}***{local[-1:]}@{domain}"


def _format_minor(amount_minor: int, currency: str, exponent: int = 2) -> str:
    exp = max(0, min(int(exponent), 3))
    if exp == 0:
        return f"{currency} {amount_minor:,}"
    divisor = 10**exp
    major = amount_minor / divisor
    return f"{currency} {major:,.{exp}f}"


def _safe_app_url(settings: Settings) -> str:
    raw = (
        settings.public_app_url or settings.oauth_public_base_url or "https://codeclap.dev"
    ).strip()
    cleaned = raw.rstrip("/")
    if cleaned.startswith("https://") or (
        not settings.is_production and cleaned.startswith("http://")
    ):
        return cleaned
    return "https://codeclap.dev"


def build_payment_confirmed_email(
    *,
    to_email: str,
    subscription: SubscriptionRecord,
    amount_paid_minor: int,
    invoice_id: Optional[str],
    event_id: str,
    settings: Settings,
) -> Dict[str, str]:
    app_url = _safe_app_url(settings)
    plan_label = (
        "Business Plan (10 users incl. admin)"
        if subscription.plan_tier == "business"
        else "Individual Plan"
    )
    cycle_label = "Annual" if subscription.billing_cycle == "annual" else "Monthly"
    amount_str = _format_minor(
        amount_paid_minor, subscription.currency, subscription.minor_unit_exponent
    )
    subtotal_str = _format_minor(
        subscription.subtotal_minor, subscription.currency, subscription.minor_unit_exponent
    )
    tax_str = _format_minor(
        subscription.tax_amount_minor, subscription.currency, subscription.minor_unit_exponent
    )
    period_start = (
        subscription.current_period_start.date().isoformat()
        if subscription.current_period_start
        else datetime.now(timezone.utc).date().isoformat()
    )
    period_end = (
        subscription.current_period_end.date().isoformat()
        if subscription.current_period_end
        else "Active"
    )
    sub_id = _clean_line(subscription.subscription_id, 64)
    inv_ref = _clean_line(invoice_id or event_id, 128)
    tax_name = _clean_line(subscription.tax_name or "Tax", 40)
    account_url = f"{app_url}/site#account"
    studio_url = f"{app_url}/ui"

    subject = "CodeClap Payment Confirmed — Your Subscription Is Now Active"
    text_body = (
        "Thank you! Your payment has been confirmed by our payment gateway and your complete "
        "CodeClap code reviewer service is now unlocked.\n\n"
        f"Plan: {plan_label} ({cycle_label})\n"
        f"Subscription ID: {sub_id}\n"
        f"Payment Reference: {inv_ref}\n"
        f"Subtotal: {subtotal_str}\n"
        f"{tax_name}: {tax_str}\n"
        f"Total Paid: {amount_str}\n"
        f"Billing Period: {period_start} to {period_end}\n\n"
        "You now have immediate access to:\n"
        "- Full CodeClap Code Reviewer web studio & API\n"
        "- macOS and Windows software downloads\n"
        "- Pre-push secret redaction, cross-model reviews, SAST/IaC checks & auto-fix\n\n"
        f"Manage account & download software: {account_url}\n"
        f"Open CodeClap Review Studio: {studio_url}\n\n"
        "Reminder: Sign in with your subscribed CodeClap account to use the service. "
        "You may cancel anytime from My Account; payments for already-charged billing periods "
        "are non-refundable except where required by applicable law, and access continues until "
        "the end of your paid billing period.\n\n"
        "— The CodeClap Team"
    )

    html_body = (
        '<!doctype html><html><body style="font-family:-apple-system,Segoe UI,Arial,sans-serif;'
        'color:#0a101d;line-height:1.5;max-width:600px;margin:0 auto;padding:24px;">'
        '<h2 style="margin:0 0 8px;color:#0f766e;">Payment Confirmed — CodeClap Unlocked</h2>'
        "<p>Your payment has been confirmed by our payment gateway. Complete CodeClap code "
        "reviewer access and macOS/Windows downloads are now active immediately.</p>"
        '<table style="width:100%;border-collapse:collapse;margin:16px 0;font-size:14px;">'
        f'<tr><td style="padding:6px 0;color:#475569;">Plan</td><td style="padding:6px 0;font-weight:600;">{html.escape(plan_label)} ({html.escape(cycle_label)})</td></tr>'
        f'<tr><td style="padding:6px 0;color:#475569;">Subscription ID</td><td style="padding:6px 0;font-family:monospace;">{html.escape(sub_id)}</td></tr>'
        f'<tr><td style="padding:6px 0;color:#475569;">Payment Reference</td><td style="padding:6px 0;font-family:monospace;">{html.escape(inv_ref)}</td></tr>'
        f'<tr><td style="padding:6px 0;color:#475569;">Subtotal</td><td style="padding:6px 0;">{html.escape(subtotal_str)}</td></tr>'
        f'<tr><td style="padding:6px 0;color:#475569;">{html.escape(tax_name)}</td><td style="padding:6px 0;">{html.escape(tax_str)}</td></tr>'
        f'<tr><td style="padding:6px 0;color:#475569;">Total Paid</td><td style="padding:6px 0;font-weight:700;">{html.escape(amount_str)}</td></tr>'
        f'<tr><td style="padding:6px 0;color:#475569;">Billing Period</td><td style="padding:6px 0;">{html.escape(period_start)} to {html.escape(period_end)}</td></tr>'
        "</table>"
        f'<p><a href="{html.escape(account_url, quote=True)}" '
        'style="display:inline-block;background:#0f766e;color:#ffffff;padding:10px 18px;'
        'border-radius:8px;text-decoration:none;font-weight:600;">Download &amp; Manage Account</a> '
        f'<a href="{html.escape(studio_url, quote=True)}" '
        'style="display:inline-block;margin-left:8px;color:#0f766e;font-weight:600;">Open Review Studio</a></p>'
        '<p style="font-size:12px;color:#64748b;margin-top:20px;">Sign in with your subscribed '
        "CodeClap account to use the service. You may cancel anytime from My Account; charged "
        "billing periods are non-refundable except where required by applicable law, and access "
        "continues until the end of the paid period.</p>"
        "</body></html>"
    )
    return {
        "to": _clean_line(to_email, 160),
        "subject": subject,
        "text": text_body,
        "html": html_body,
    }


def _send_via_smtp_sync(
    *,
    host: str,
    port: int,
    username: Optional[str],
    password: Optional[str],
    from_email: str,
    use_tls: bool,
    message: Dict[str, str],
) -> None:
    msg = EmailMessage()
    msg["From"] = _clean_line(from_email, 160)
    msg["To"] = _clean_line(message["to"], 160)
    msg["Subject"] = _clean_line(message["subject"], 200)
    msg.set_content(message["text"])
    msg.add_alternative(message["html"], subtype="html")

    with smtplib.SMTP(host, port, timeout=10) as smtp:
        if use_tls:
            smtp.starttls(context=ssl.create_default_context())
        if username and password:
            smtp.login(username, password)
        smtp.send_message(msg)


class NotificationLedger:
    """Bounded in-memory ledger of payment email dispatch attempts (masked recipients only)."""

    def __init__(self, maxlen: int = 1000) -> None:
        self._lock = threading.Lock()
        self._items: Deque[Dict[str, Any]] = deque(maxlen=maxlen)

    def record(
        self,
        *,
        subscription_id: str,
        event_id: str,
        to_email: str,
        channel: str,
        sent: bool,
        reason: str = "",
    ) -> Dict[str, Any]:
        entry = {
            "notification_id": f"ntf-{uuid.uuid4().hex[:10]}",
            "subscription_id": subscription_id,
            "event_id": event_id,
            "recipient_masked": _mask_email(to_email) if to_email else "",
            "channel": channel,
            "sent": sent,
            "reason": reason,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            self._items.appendleft(entry)
        return entry

    def list_recent(self, limit: int = 50) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            return list(self._items)[:safe_limit]

    def reset(self) -> None:
        with self._lock:
            self._items.clear()


_ledger_instance: Optional[NotificationLedger] = None
_ledger_lock = threading.Lock()


def get_notification_ledger() -> NotificationLedger:
    global _ledger_instance
    if _ledger_instance is None:
        with _ledger_lock:
            if _ledger_instance is None:
                _ledger_instance = NotificationLedger()
    return _ledger_instance


async def send_payment_confirmed_email(
    *,
    to_email: Optional[str],
    subscription: SubscriptionRecord,
    amount_paid_minor: int,
    invoice_id: Optional[str],
    event_id: str,
    settings: Optional[Settings] = None,
) -> Dict[str, Any]:
    """Dispatches a payment-confirmed unlock email via SMTP or allowlisted HTTPS webhook."""
    cfg = settings or get_settings()
    ledger = get_notification_ledger()
    cleaned_to = _clean_line(to_email, 160).lower()
    if not cleaned_to or not _EMAIL_RE.fullmatch(cleaned_to):
        rec = ledger.record(
            subscription_id=subscription.subscription_id,
            event_id=event_id,
            to_email=cleaned_to,
            channel="none",
            sent=False,
            reason="missing_or_invalid_recipient_email",
        )
        return {"sent": False, "channel": "none", "reason": rec["reason"]}

    email_msg = build_payment_confirmed_email(
        to_email=cleaned_to,
        subscription=subscription,
        amount_paid_minor=amount_paid_minor,
        invoice_id=invoice_id,
        event_id=event_id,
        settings=cfg,
    )

    # Prefer HTTPS email webhook when configured and allowlisted (SSRF-guarded).
    webhook_url = (
        cfg.payment_email_webhook_url.get_secret_value().strip()
        if cfg.payment_email_webhook_url
        else ""
    )
    if webhook_url:
        if not _is_safe_alert_webhook_url(webhook_url, cfg.payment_email_allowed_hosts):
            logger.error("Rejected unsafe PAYMENT_EMAIL_WEBHOOK_URL (SSRF/allowlist guard).")
            ledger.record(
                subscription_id=subscription.subscription_id,
                event_id=event_id,
                to_email=cleaned_to,
                channel="webhook",
                sent=False,
                reason="unsafe_webhook_url",
            )
            return {"sent": False, "channel": "webhook", "reason": "unsafe_webhook_url"}
        try:
            payload = {
                "from": _clean_line(cfg.smtp_from_email, 160),
                "to": [email_msg["to"]],
                "subject": email_msg["subject"],
                "text": email_msg["text"],
                "html": email_msg["html"],
                "subscription_id": subscription.subscription_id,
                "event_id": event_id,
            }
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                resp = await client.post(webhook_url, json=payload)
            ok = 200 <= resp.status_code < 300
            ledger.record(
                subscription_id=subscription.subscription_id,
                event_id=event_id,
                to_email=cleaned_to,
                channel="webhook",
                sent=ok,
                reason="" if ok else f"http_{resp.status_code}",
            )
            if not ok:
                logger.error(
                    "Payment confirmation email webhook returned HTTP %s sub=%s",
                    resp.status_code,
                    subscription.subscription_id,
                )
            return {
                "sent": ok,
                "channel": "webhook",
                "reason": "" if ok else f"http_{resp.status_code}",
            }
        except Exception as exc:
            reason = type(exc).__name__
            logger.error(
                "Payment confirmation email webhook failed (%s) sub=%s",
                reason,
                subscription.subscription_id,
            )
            ledger.record(
                subscription_id=subscription.subscription_id,
                event_id=event_id,
                to_email=cleaned_to,
                channel="webhook",
                sent=False,
                reason=reason,
            )
            return {"sent": False, "channel": "webhook", "reason": reason}

    # Otherwise use SMTP if configured.
    smtp_host = (cfg.smtp_host or "").strip()
    if smtp_host:
        smtp_pw = cfg.smtp_password.get_secret_value() if cfg.smtp_password else None
        try:
            await asyncio.to_thread(
                _send_via_smtp_sync,
                host=smtp_host,
                port=cfg.smtp_port,
                username=(cfg.smtp_username or "").strip() or None,
                password=smtp_pw,
                from_email=cfg.smtp_from_email,
                use_tls=cfg.smtp_use_tls,
                message=email_msg,
            )
            ledger.record(
                subscription_id=subscription.subscription_id,
                event_id=event_id,
                to_email=cleaned_to,
                channel="smtp",
                sent=True,
                reason="",
            )
            logger.info(
                "AUDIT payment_confirmation_email_sent channel=smtp sub=%s to=%s",
                subscription.subscription_id,
                _mask_email(cleaned_to),
            )
            return {"sent": True, "channel": "smtp", "reason": ""}
        except Exception as exc:
            reason = type(exc).__name__
            logger.error(
                "Payment confirmation SMTP failed (%s) sub=%s",
                reason,
                subscription.subscription_id,
            )
            ledger.record(
                subscription_id=subscription.subscription_id,
                event_id=event_id,
                to_email=cleaned_to,
                channel="smtp",
                sent=False,
                reason=reason,
            )
            return {"sent": False, "channel": "smtp", "reason": reason}

    # Fail cleanly without crashing unlock when no mail transport is configured yet.
    logger.warning(
        "AUDIT payment_confirmation_email_unconfigured sub=%s to=%s",
        subscription.subscription_id,
        _mask_email(cleaned_to),
    )
    ledger.record(
        subscription_id=subscription.subscription_id,
        event_id=event_id,
        to_email=cleaned_to,
        channel="unconfigured",
        sent=False,
        reason="email_transport_not_configured",
    )
    return {
        "sent": False,
        "channel": "unconfigured",
        "reason": "email_transport_not_configured",
    }
