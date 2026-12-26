"""Optional fail-closed CAPTCHA verification for login, signup, and OTP endpoints.

When `CAPTCHA_REQUIRED=false` (default in local dev/test), verification is a no-op.
When `CAPTCHA_REQUIRED=true`, every protected request must include a valid provider token
verified server-to-server against Cloudflare Turnstile or Google reCAPTCHA.
"""

import logging
from typing import Optional

import httpx
from fastapi import HTTPException, status

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_PROVIDER_URLS = {
    "turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    "recaptcha": "https://www.google.com/recaptcha/api/siteverify",
}


async def verify_captcha_if_required(
    token: Optional[str],
    *,
    client_ip: Optional[str] = None,
) -> None:
    """Raises HTTP 403/503 if CAPTCHA is required and missing, invalid, or misconfigured."""
    settings = get_settings()
    if not settings.captcha_required:
        return

    provider = (settings.captcha_provider or "turnstile").strip().lower()
    verify_url = _PROVIDER_URLS.get(provider)
    secret = (
        settings.captcha_secret_key.get_secret_value().strip()
        if settings.captcha_secret_key
        else ""
    )
    if not verify_url or not secret:
        logger.error("CAPTCHA_REQUIRED=true but provider/secret is misconfigured.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Bot verification service is misconfigured.",
        )

    cleaned_tok = (token or "").strip()
    if not cleaned_tok or len(cleaned_tok) > 4096:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CAPTCHA verification token is required.",
        )

    payload = {"secret": secret, "response": cleaned_tok}
    if client_ip and client_ip != "unknown":
        payload["remoteip"] = client_ip

    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            resp = await client.post(verify_url, data=payload)
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        logger.warning("CAPTCHA verification request failed (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to verify CAPTCHA right now. Please try again.",
        ) from exc

    if not isinstance(data, dict) or not data.get("success"):
        logger.warning("AUDIT captcha_rejected provider=%s", provider)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CAPTCHA verification failed.",
        )
