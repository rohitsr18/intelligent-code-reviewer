"""Secure Admin Auth: email/phone sign-in, scrypt hashing, OTP password reset & granular RBAC.

Security properties:
- Passwords hashed with per-user salted OWASP PBKDF2-HMAC-SHA256 (600,000 iterations; portable across macOS LibreSSL & Linux OpenSSL, zero external deps).
- Session tokens are 256-bit random opaque tokens stored only as SHA-256 digests.
- OTPs are 6-digit CSPRNG codes stored only as keyed HMAC-SHA256 digests, TTL 5 min, max 5 tries,
  rate-limited (3 requests / 15 min), and single-use.
- Anti-enumeration: login runs dummy scrypt for unknown users; forgot-password always returns
  a generic 200 response.
- Post-reset / disable / role-downgrade immediately revokes all active sessions for that user.
- Zero hardcoded default passwords.
"""

import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
from pydantic import BaseModel, Field, field_validator

from app.admin.alerts import _is_safe_alert_webhook_url
from app.admin.models import _reject_raw_pan
from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

ADMIN_SESSION_COOKIE = "cs_admin_session"
ADMIN_CSRF_HEADER = "X-Admin-CSRF"

_EMAIL_RE = re.compile(r"^[^@\s\r\n]{1,64}@[^@\s\r\n]+\.[^@\s\r\n]{2,}$")
_PHONE_CLEAN_RE = re.compile(r"[^\d+]")
_PHONE_E164_RE = re.compile(r"^\+?[1-9]\d{6,14}$")

_PBKDF2_ITERATIONS = 600_000
_PBKDF2_DKLEN = 32

_MAX_LOGIN_FAILURES = 5
_MAX_GLOBAL_IDENTIFIER_FAILURES = 20
_LOCKOUT_SECONDS = 900  # 15 min

_OTP_TTL_SECONDS = 300  # 5 min
_OTP_MAX_ATTEMPTS = 5
_OTP_RATE_LIMIT_MAX = 3
_OTP_RATE_LIMIT_WINDOW_SECONDS = 900  # 15 min

_MAX_USERS = 10_000
_MAX_SESSIONS = 20_000
_MAX_OTPS = 5_000
_MAX_TRACKER_KEYS = 20_000
_PASSWORD_HISTORY_SIZE = 5

# Ephemeral per-process HMAC key used solely to hash short-lived OTP codes in memory
_OTP_HMAC_KEY = secrets.token_bytes(32)


class AdminAccessRole(str, Enum):
    SUPER_ADMIN = "super_admin"
    WEBSITE_MANAGER = "website_manager"
    PERF_ENGINEER = "perf_engineer"
    SUPPORT_VIEWER = "support_viewer"


ROLE_PERMISSIONS: Dict[AdminAccessRole, Tuple[str, ...]] = {
    AdminAccessRole.SUPER_ADMIN: (
        "overview",
        "website_manage",
        "billing_view",
        "billing_manage",
        "performance_manage",
        "alerts_manage",
        "users_manage",
        "audit_view",
    ),
    AdminAccessRole.WEBSITE_MANAGER: (
        "overview",
        "website_manage",
        "billing_view",
        "billing_manage",
    ),
    AdminAccessRole.PERF_ENGINEER: (
        "overview",
        "performance_manage",
        "alerts_manage",
    ),
    AdminAccessRole.SUPPORT_VIEWER: (
        "overview",
        "audit_view",
    ),
}

ROLE_LABELS: Dict[AdminAccessRole, str] = {
    AdminAccessRole.SUPER_ADMIN: "Super Admin (Full Access)",
    AdminAccessRole.WEBSITE_MANAGER: "Website & Billing Manager",
    AdminAccessRole.PERF_ENGINEER: "Code Reviewer Performance Engineer",
    AdminAccessRole.SUPPORT_VIEWER: "Support Viewer (Read-Only)",
}


def normalize_email(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    val = raw.strip().lower()
    if not val:
        return None
    if not _EMAIL_RE.fullmatch(val):
        raise ValueError("Invalid email address format.")
    return val


def normalize_phone(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    cleaned = _PHONE_CLEAN_RE.sub("", raw.strip())
    if not cleaned:
        return None
    if not _PHONE_E164_RE.fullmatch(cleaned):
        raise ValueError("Phone number must contain 7-15 digits (optional leading +).")
    return cleaned if cleaned.startswith("+") else f"+{cleaned}"


def classify_identifier(raw: str) -> Tuple[str, str]:
    """Returns ('email' | 'phone', normalized_value)."""
    trimmed = (raw or "").strip()
    if "@" in trimmed:
        val = normalize_email(trimmed)
        assert val is not None
        return "email", val
    val = normalize_phone(trimmed)
    if val is None:
        raise ValueError("Enter a valid email address or phone number.")
    return "phone", val


def mask_identifier(kind: str, value: str) -> str:
    if kind == "email" and "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:1]}***{local[-1:] if len(local) > 2 else ''}@{domain}"
    if len(value) >= 4:
        return f"***{value[-4:]}"
    return "***"


def validate_password_strength(password: str) -> str:
    if len(password) < 12 or len(password) > 128:
        raise ValueError("Password must be between 12 and 128 characters.")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise ValueError(
            "Password must include at least 3 of: lowercase, uppercase, digit, symbol."
        )
    return password


def validate_strong_password_strict(password: str) -> str:
    """Strict policy for rotating temporary/expired admin passwords (all 4 character classes)."""
    if len(password) < 12 or len(password) > 128:
        raise ValueError("Password must be between 12 and 128 characters.")
    missing: List[str] = []
    if not any(c.islower() for c in password):
        missing.append("lowercase letter")
    if not any(c.isupper() for c in password):
        missing.append("uppercase letter")
    if not any(c.isdigit() for c in password):
        missing.append("number")
    if not any(not c.isalnum() for c in password):
        missing.append("symbol")
    if missing:
        raise ValueError(f"Password must include: {', '.join(missing)}.")
    return password


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        _PBKDF2_ITERATIONS,
        dklen=_PBKDF2_DKLEN,
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iters_s, salt_hex, hash_hex = stored_hash.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        cand = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            int(iters_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(cand, expected)
    except Exception:
        return False


_DUMMY_HASH = hash_password("Dummy-Anti-Enum-Password-99!")


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _hash_otp(user_id: str, salt_hex: str, otp: str) -> str:
    msg = f"{user_id}:{salt_hex}:{otp}".encode()
    return hmac.new(_OTP_HMAC_KEY, msg, hashlib.sha256).hexdigest()


class AdminUserPublic(BaseModel):
    user_id: str
    display_name: str
    email: Optional[str] = None
    phone_masked: Optional[str] = None
    access_role: AdminAccessRole
    role_label: str
    permissions: List[str]
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None
    must_change_password: bool = False
    password_changed_at: datetime
    password_expires_at: datetime
    password_expired: bool = False
    password_days_remaining: int = 45
    password_change_required: bool = False


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_strict_pw(cls, v: str) -> str:
        return validate_strong_password_strict(v)


class AdminLoginRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)
    captcha_token: Optional[str] = Field(default=None, max_length=4096)


class ForgotPasswordRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=160)
    captcha_token: Optional[str] = Field(default=None, max_length=4096)


class ResetPasswordRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=160)
    otp: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    new_password: str = Field(..., min_length=12, max_length=128)
    captcha_token: Optional[str] = Field(default=None, max_length=4096)

    @field_validator("new_password")
    @classmethod
    def check_strength(cls, v: str) -> str:
        return validate_password_strength(v)


class AdminUserCreateRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=80)
    email: Optional[str] = Field(default=None, max_length=160)
    phone: Optional[str] = Field(default=None, max_length=24)
    password: str = Field(..., min_length=12, max_length=128)
    access_role: AdminAccessRole = AdminAccessRole.SUPPORT_VIEWER
    require_password_change: bool = False

    @field_validator("display_name")
    @classmethod
    def check_name(cls, v: str) -> str:
        cleaned = _reject_raw_pan(v.strip())
        assert cleaned is not None
        return cleaned

    @field_validator("email")
    @classmethod
    def check_email(cls, v: Optional[str]) -> Optional[str]:
        return normalize_email(v)

    @field_validator("phone")
    @classmethod
    def check_phone(cls, v: Optional[str]) -> Optional[str]:
        return normalize_phone(v)

    @field_validator("password")
    @classmethod
    def check_pw(cls, v: str) -> str:
        return validate_password_strength(v)


class AdminUserUpdateRequest(BaseModel):
    access_role: Optional[AdminAccessRole] = None
    is_active: Optional[bool] = None


class _InternalUserRecord:
    def __init__(
        self,
        *,
        user_id: str,
        display_name: str,
        email: Optional[str],
        phone: Optional[str],
        password_hash: str,
        access_role: AdminAccessRole,
        is_active: bool = True,
        must_change_password: bool = False,
        password_changed_at: Optional[datetime] = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        self.user_id = user_id
        self.display_name = display_name
        self.email = email
        self.phone = phone
        self.password_hash = password_hash
        self.password_history: List[str] = [password_hash]
        self.access_role = access_role
        self.is_active = is_active
        self.created_at = now
        self.last_login_at: Optional[datetime] = None
        self.must_change_password = must_change_password
        self.password_changed_at = password_changed_at or now
        self.failed_attempts = 0
        self.locked_until_mono = 0.0

    def to_public(self) -> AdminUserPublic:
        now = datetime.now(timezone.utc)
        max_age = get_settings().admin_password_max_age_days
        expires_at = self.password_changed_at + timedelta(days=max_age)
        remaining_secs = (expires_at - now).total_seconds()
        expired = remaining_secs <= 0
        days_left = 0 if expired else max(1, int((remaining_secs + 86_399) // 86_400))
        return AdminUserPublic(
            user_id=self.user_id,
            display_name=self.display_name,
            email=self.email,
            phone_masked=mask_identifier("phone", self.phone) if self.phone else None,
            access_role=self.access_role,
            role_label=ROLE_LABELS[self.access_role],
            permissions=list(ROLE_PERMISSIONS[self.access_role]),
            is_active=self.is_active,
            created_at=self.created_at,
            last_login_at=self.last_login_at,
            must_change_password=self.must_change_password,
            password_changed_at=self.password_changed_at,
            password_expires_at=expires_at,
            password_expired=expired,
            password_days_remaining=days_left,
            password_change_required=(self.must_change_password or expired),
        )


class _SessionRecord:
    def __init__(self, *, user_id: str, csrf_token: str, expires_at_mono: float) -> None:
        self.user_id = user_id
        self.csrf_token = csrf_token
        self.expires_at_mono = expires_at_mono


class _OtpRecord:
    def __init__(
        self,
        *,
        user_id: str,
        channel: str,
        salt_hex: str,
        otp_hash: str,
        expires_at_mono: float,
    ) -> None:
        self.user_id = user_id
        self.channel = channel
        self.salt_hex = salt_hex
        self.otp_hash = otp_hash
        self.expires_at_mono = expires_at_mono
        self.attempts = 0


class AdminAuthError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(message)


class AdminAuthStore:
    """Thread-safe in-memory store for admin users, opaque sessions, and OTP reset codes."""

    def __init__(self, otp_sender: Optional[Callable[[str, str, str], None]] = None) -> None:
        self._lock = threading.Lock()
        self._users: Dict[str, _InternalUserRecord] = {}
        self._sessions: Dict[str, _SessionRecord] = {}  # sha256(token) -> _SessionRecord
        self._otps: Dict[str, _OtpRecord] = {}  # user_id -> _OtpRecord
        self._otp_rate: Dict[str, List[float]] = {}  # normalized_identifier or ip -> timestamps
        self._ip_user_failures: Dict[Tuple[str, str], Tuple[int, float]] = {}
        self._otp_sender = otp_sender
        self._bootstrapped_from_env = False

    def _prune_sessions_unlocked(self, now_mono: float) -> None:
        if len(self._sessions) < _MAX_SESSIONS:
            return
        expired = [k for k, s in self._sessions.items() if s.expires_at_mono <= now_mono]
        for k in expired:
            self._sessions.pop(k, None)
        while len(self._sessions) >= _MAX_SESSIONS:
            self._sessions.pop(next(iter(self._sessions)), None)

    def _prune_tracker_unlocked(self, now_mono: float) -> None:
        if len(self._ip_user_failures) >= _MAX_TRACKER_KEYS:
            stale = [
                k
                for k, (cnt, lock_until) in self._ip_user_failures.items()
                if lock_until <= now_mono and cnt == 0
            ]
            for stale_fk in stale:
                self._ip_user_failures.pop(stale_fk, None)
            while len(self._ip_user_failures) >= _MAX_TRACKER_KEYS:
                self._ip_user_failures.pop(next(iter(self._ip_user_failures)), None)
        if len(self._otp_rate) >= _MAX_TRACKER_KEYS:
            stale_keys = [
                rk
                for rk, ts in self._otp_rate.items()
                if not ts or (now_mono - ts[-1]) >= _OTP_RATE_LIMIT_WINDOW_SECONDS
            ]
            for rk in stale_keys:
                self._otp_rate.pop(rk, None)
            while len(self._otp_rate) >= _MAX_TRACKER_KEYS:
                self._otp_rate.pop(next(iter(self._otp_rate)), None)
        if len(self._otps) >= _MAX_OTPS:
            stale_otps = [ok_id for ok_id, o in self._otps.items() if o.expires_at_mono <= now_mono]
            for ok_id in stale_otps:
                self._otps.pop(ok_id, None)
            while len(self._otps) >= _MAX_OTPS:
                self._otps.pop(next(iter(self._otps)), None)

    def ensure_env_bootstrap(self, settings: Optional[Settings] = None) -> None:
        cfg = settings or get_settings()
        with self._lock:
            if self._bootstrapped_from_env or self._users:
                return
            self._bootstrapped_from_env = True
            raw_pw = (
                cfg.admin_bootstrap_password.get_secret_value().strip()
                if cfg.admin_bootstrap_password
                else ""
            )
            email_raw = cfg.admin_bootstrap_email
            phone_raw = cfg.admin_bootstrap_phone
            if not raw_pw or (not email_raw and not phone_raw):
                return
            try:
                validate_password_strength(raw_pw)
                email = normalize_email(email_raw) if email_raw else None
                phone = normalize_phone(phone_raw) if phone_raw else None
            except ValueError as exc:
                logger.warning("ADMIN_BOOTSTRAP_* ignored due to validation error: %s", exc)
                return
            uid = f"adm-{uuid.uuid4().hex[:10]}"
            self._users[uid] = _InternalUserRecord(
                user_id=uid,
                display_name="Primary Admin",
                email=email,
                phone=phone,
                password_hash=hash_password(raw_pw),
                access_role=AdminAccessRole.SUPER_ADMIN,
                must_change_password=bool(cfg.admin_bootstrap_must_change_password),
            )
            logger.info(
                "AUDIT admin_bootstrap_user_created user_id=%s must_change_password=%s",
                uid,
                bool(cfg.admin_bootstrap_must_change_password),
            )

    def has_any_user(self) -> bool:
        self.ensure_env_bootstrap()
        with self._lock:
            return bool(self._users)

    def _find_by_identifier_unlocked(
        self, kind: str, norm_val: str
    ) -> Optional[_InternalUserRecord]:
        for rec in self._users.values():
            if kind == "email" and rec.email == norm_val:
                return rec
            if kind == "phone" and rec.phone == norm_val:
                return rec
        return None

    def _revoke_user_sessions_unlocked(self, user_id: str) -> None:
        stale = [th for th, sess in self._sessions.items() if sess.user_id == user_id]
        for th in stale:
            self._sessions.pop(th, None)

    def _active_super_admin_count_unlocked(self) -> int:
        return sum(
            1
            for u in self._users.values()
            if u.is_active and u.access_role == AdminAccessRole.SUPER_ADMIN
        )

    def create_user(self, req: AdminUserCreateRequest) -> AdminUserPublic:
        if not req.email and not req.phone:
            raise AdminAuthError(422, "Provide at least an email address or a phone number.")
        pw_hash = hash_password(req.password)
        with self._lock:
            if len(self._users) >= _MAX_USERS:
                raise AdminAuthError(503, "User capacity limit reached.")
            if req.email and self._find_by_identifier_unlocked("email", req.email) is not None:
                raise AdminAuthError(409, "An account with this email already exists.")
            if req.phone and self._find_by_identifier_unlocked("phone", req.phone) is not None:
                raise AdminAuthError(409, "An account with this phone number already exists.")
            uid = f"adm-{uuid.uuid4().hex[:10]}"
            rec = _InternalUserRecord(
                user_id=uid,
                display_name=req.display_name,
                email=req.email,
                phone=req.phone,
                password_hash=pw_hash,
                access_role=req.access_role,
                must_change_password=req.require_password_change,
            )
            self._users[uid] = rec
            return rec.to_public()

    def list_users(self) -> List[AdminUserPublic]:
        self.ensure_env_bootstrap()
        with self._lock:
            items = [u.to_public() for u in self._users.values()]
        return sorted(items, key=lambda u: u.created_at, reverse=True)

    def update_user(self, user_id: str, req: AdminUserUpdateRequest) -> AdminUserPublic:
        with self._lock:
            rec = self._users.get(user_id)
            if rec is None:
                raise AdminAuthError(404, "Admin user not found.")
            next_role = req.access_role if req.access_role is not None else rec.access_role
            next_active = req.is_active if req.is_active is not None else rec.is_active
            was_super = rec.is_active and rec.access_role == AdminAccessRole.SUPER_ADMIN
            will_be_super = next_active and next_role == AdminAccessRole.SUPER_ADMIN
            if was_super and not will_be_super and self._active_super_admin_count_unlocked() <= 1:
                raise AdminAuthError(
                    409, "Cannot disable or demote the last active Super Admin account."
                )
            role_downgraded = next_role != rec.access_role
            rec.access_role = next_role
            rec.is_active = next_active
            if not next_active or role_downgraded:
                self._revoke_user_sessions_unlocked(user_id)
            return rec.to_public()

    def delete_user(self, user_id: str) -> None:
        with self._lock:
            rec = self._users.get(user_id)
            if rec is None:
                raise AdminAuthError(404, "Admin user not found.")
            if (
                rec.is_active
                and rec.access_role == AdminAccessRole.SUPER_ADMIN
                and self._active_super_admin_count_unlocked() <= 1
            ):
                raise AdminAuthError(409, "Cannot delete the last active Super Admin account.")
            self._revoke_user_sessions_unlocked(user_id)
            self._otps.pop(user_id, None)
            self._users.pop(user_id, None)

    def authenticate(
        self,
        identifier: str,
        password: str,
        *,
        ttl_seconds: Optional[int] = None,
        client_ip: str = "local",
    ) -> Tuple[str, str, AdminUserPublic]:
        """Authenticates via email/phone + password with (ip, user) + global lockout guards."""
        self.ensure_env_bootstrap()
        try:
            kind, norm_val = classify_identifier(identifier)
        except ValueError as exc:
            verify_password(password, _DUMMY_HASH)
            raise AdminAuthError(401, "Invalid credentials.") from exc

        safe_ip = (client_ip or "local")[:64]
        now_mono = time.monotonic()
        is_locked = False
        with self._lock:
            rec = self._find_by_identifier_unlocked(kind, norm_val)
            if rec is None:
                pw_to_check = _DUMMY_HASH
            else:
                _, ip_lock_until = self._ip_user_failures.get((safe_ip, rec.user_id), (0, 0.0))
                if ip_lock_until > now_mono or rec.locked_until_mono > now_mono:
                    is_locked = True
                    pw_to_check = _DUMMY_HASH
                else:
                    pw_to_check = rec.password_hash

        # Always run PBKDF2 even when locked/unknown to eliminate timing oracle
        ok = verify_password(password, pw_to_check)
        if is_locked:
            raise AdminAuthError(429, "Account temporarily locked due to repeated failed attempts.")

        with self._lock:
            self._prune_tracker_unlocked(time.monotonic())
            self._prune_sessions_unlocked(time.monotonic())
            rec = self._find_by_identifier_unlocked(kind, norm_val)
            if rec is None or not rec.is_active or not ok:
                if rec is not None:
                    now2 = time.monotonic()
                    fkey = (safe_ip, rec.user_id)
                    cur_cnt, _ = self._ip_user_failures.get(fkey, (0, 0.0))
                    cur_cnt += 1
                    if cur_cnt >= _MAX_LOGIN_FAILURES:
                        self._ip_user_failures[fkey] = (0, now2 + _LOCKOUT_SECONDS)
                    else:
                        self._ip_user_failures[fkey] = (cur_cnt, 0.0)
                    rec.failed_attempts += 1
                    if rec.failed_attempts >= _MAX_GLOBAL_IDENTIFIER_FAILURES:
                        rec.locked_until_mono = now2 + _LOCKOUT_SECONDS
                        rec.failed_attempts = 0
                raise AdminAuthError(401, "Invalid credentials.")

            self._ip_user_failures.pop((safe_ip, rec.user_id), None)
            rec.failed_attempts = 0
            rec.locked_until_mono = 0.0
            rec.last_login_at = datetime.now(timezone.utc)
            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ttl = ttl_seconds or get_settings().admin_session_ttl_seconds
            self._sessions[_hash_token(raw_token)] = _SessionRecord(
                user_id=rec.user_id,
                csrf_token=csrf_token,
                expires_at_mono=time.monotonic() + ttl,
            )
            return raw_token, csrf_token, rec.to_public()

    def get_session(self, raw_token: str) -> Optional[Tuple[AdminUserPublic, str]]:
        if not raw_token:
            return None
        th = _hash_token(raw_token)
        now_mono = time.monotonic()
        with self._lock:
            sess = self._sessions.get(th)
            if sess is None or sess.expires_at_mono <= now_mono:
                self._sessions.pop(th, None)
                return None
            rec = self._users.get(sess.user_id)
            if rec is None or not rec.is_active:
                self._sessions.pop(th, None)
                return None
            return rec.to_public(), sess.csrf_token

    def revoke_session(self, raw_token: str) -> None:
        if raw_token:
            with self._lock:
                self._sessions.pop(_hash_token(raw_token), None)

    async def request_password_reset_otp(
        self, identifier: str, *, client_ip: str = "local"
    ) -> Dict[str, Any]:
        """Generates and delivers a 6-digit single-use OTP (uniform anti-enumeration response)."""
        self.ensure_env_bootstrap()
        generic_resp: Dict[str, Any] = {
            "message": (
                "If an active account matches that email or phone number, "
                "a 6-digit verification OTP has been dispatched."
            ),
            "expires_in_seconds": _OTP_TTL_SECONDS,
        }
        try:
            kind, norm_val = classify_identifier(identifier)
        except ValueError:
            return generic_resp

        safe_ip = (client_ip or "local")[:64]
        now_mono = time.monotonic()
        with self._lock:
            self._prune_tracker_unlocked(now_mono)
            hist = [
                t
                for t in self._otp_rate.get(norm_val, [])
                if (now_mono - t) < _OTP_RATE_LIMIT_WINDOW_SECONDS
            ]
            ip_key = f"ip:{safe_ip}"
            ip_hist = [
                t
                for t in self._otp_rate.get(ip_key, [])
                if (now_mono - t) < _OTP_RATE_LIMIT_WINDOW_SECONDS
            ]
            if len(hist) >= _OTP_RATE_LIMIT_MAX or len(ip_hist) >= (_OTP_RATE_LIMIT_MAX * 3):
                raise AdminAuthError(429, "Too many OTP requests. Please wait before trying again.")
            hist.append(now_mono)
            ip_hist.append(now_mono)
            self._otp_rate[norm_val] = hist
            self._otp_rate[ip_key] = ip_hist

            rec = self._find_by_identifier_unlocked(kind, norm_val)
            if rec is None or not rec.is_active:
                return generic_resp

            otp = f"{secrets.randbelow(1_000_000):06d}"
            salt_hex = secrets.token_hex(8)
            self._otps[rec.user_id] = _OtpRecord(
                user_id=rec.user_id,
                channel=kind,
                salt_hex=salt_hex,
                otp_hash=_hash_otp(rec.user_id, salt_hex, otp),
                expires_at_mono=now_mono + _OTP_TTL_SECONDS,
            )
            uid = rec.user_id

        await self._deliver_otp(kind, norm_val, otp, uid)
        # Return byte-identical keys whether account exists or not (zero enumeration oracle)
        return generic_resp

    async def _deliver_otp(self, channel: str, target: str, otp: str, user_id: str) -> None:
        settings = get_settings()
        if self._otp_sender is not None:
            self._otp_sender(channel, target, otp)
            return

        masked = mask_identifier(channel, target)
        raw_url = (
            settings.admin_otp_webhook_url.get_secret_value().strip()
            if settings.admin_otp_webhook_url
            else ""
        )
        if raw_url:
            if not _is_safe_alert_webhook_url(raw_url, settings.admin_alert_allowed_hosts):
                logger.error("Rejected unsafe ADMIN_OTP_WEBHOOK_URL (SSRF/allowlist guard).")
                return
            try:
                async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                    await client.post(
                        raw_url,
                        json={
                            "channel": channel,
                            "destination": target,
                            "otp": otp,
                            "expires_in_seconds": _OTP_TTL_SECONDS,
                            "purpose": "admin_password_reset",
                        },
                    )
                logger.info(
                    "AUDIT admin_otp_dispatched user=%s channel=%s dest=%s",
                    user_id,
                    channel,
                    masked,
                )
                return
            except Exception as exc:
                logger.error("Failed to dispatch OTP webhook (%s)", type(exc).__name__)
                return

        if settings.is_local_env and settings.admin_otp_debug_log:
            logger.warning(
                "DEV_ONLY ADMIN_OTP channel=%s dest=%s otp=%s (disable in production)",
                channel,
                masked,
                otp,
            )
        else:
            logger.info(
                "AUDIT admin_otp_generated user=%s channel=%s dest=%s provider=unconfigured",
                user_id,
                channel,
                masked,
            )

    def change_password(
        self,
        user_id: str,
        current_password: str,
        new_password: str,
        *,
        client_ip: str = "local",
    ) -> Tuple[str, str, AdminUserPublic]:
        """Verifies current password, enforces strict strength + no reuse, resets 45-day timer & rotates session."""
        self.ensure_env_bootstrap()
        try:
            validate_strong_password_strict(new_password)
        except ValueError as exc:
            raise AdminAuthError(422, str(exc)) from exc
        if new_password == current_password:
            raise AdminAuthError(400, "New password must be different from your current password.")

        safe_ip = (client_ip or "local")[:64]
        with self._lock:
            rec = self._users.get(user_id)
            if rec is None or not rec.is_active:
                raise AdminAuthError(401, "Account is not active.")
            pw_to_check = rec.password_hash
            history_snapshot = list(rec.password_history)

        if not verify_password(current_password, pw_to_check):
            with self._lock:
                rec_f = self._users.get(user_id)
                if rec_f is not None:
                    now2 = time.monotonic()
                    fkey = (safe_ip, rec_f.user_id)
                    cur_cnt, _ = self._ip_user_failures.get(fkey, (0, 0.0))
                    cur_cnt += 1
                    if cur_cnt >= _MAX_LOGIN_FAILURES:
                        self._ip_user_failures[fkey] = (0, now2 + _LOCKOUT_SECONDS)
                    else:
                        self._ip_user_failures[fkey] = (cur_cnt, 0.0)
            raise AdminAuthError(401, "Current password is incorrect.")

        for old_hash in history_snapshot:
            if verify_password(new_password, old_hash):
                raise AdminAuthError(400, "Cannot reuse your current or recently used password.")

        new_hash = hash_password(new_password)
        now_utc = datetime.now(timezone.utc)
        with self._lock:
            rec2 = self._users.get(user_id)
            if rec2 is None or not rec2.is_active:
                raise AdminAuthError(401, "Account is not active.")
            rec2.password_hash = new_hash
            rec2.password_history.append(new_hash)
            rec2.password_history = rec2.password_history[-_PASSWORD_HISTORY_SIZE:]
            rec2.must_change_password = False
            rec2.password_changed_at = now_utc
            rec2.failed_attempts = 0
            rec2.locked_until_mono = 0.0
            stale_ip_locks = [fk for fk in self._ip_user_failures if fk[1] == user_id]
            for fk in stale_ip_locks:
                self._ip_user_failures.pop(fk, None)
            self._revoke_user_sessions_unlocked(user_id)
            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ttl = get_settings().admin_session_ttl_seconds
            self._sessions[_hash_token(raw_token)] = _SessionRecord(
                user_id=user_id,
                csrf_token=csrf_token,
                expires_at_mono=time.monotonic() + ttl,
            )
            return raw_token, csrf_token, rec2.to_public()

    def reset_password_with_otp(self, identifier: str, otp: str, new_password: str) -> str:
        """Verifies OTP, enforces strict strength + no reuse, resets 45-day timer & revokes sessions."""
        self.ensure_env_bootstrap()
        validate_strong_password_strict(new_password)
        try:
            kind, norm_val = classify_identifier(identifier)
        except ValueError as exc:
            raise AdminAuthError(400, "Invalid or expired OTP.") from exc

        now_mono = time.monotonic()
        with self._lock:
            rec = self._find_by_identifier_unlocked(kind, norm_val)
            if rec is None or not rec.is_active:
                raise AdminAuthError(400, "Invalid or expired OTP.")
            otp_rec = self._otps.get(rec.user_id)
            if otp_rec is None or otp_rec.expires_at_mono <= now_mono:
                self._otps.pop(rec.user_id, None)
                raise AdminAuthError(400, "Invalid or expired OTP.")
            otp_rec.attempts += 1
            cand_hash = _hash_otp(rec.user_id, otp_rec.salt_hex, otp)
            if not hmac.compare_digest(cand_hash, otp_rec.otp_hash):
                if otp_rec.attempts >= _OTP_MAX_ATTEMPTS:
                    self._otps.pop(rec.user_id, None)
                raise AdminAuthError(400, "Invalid or expired OTP.")

            # Single-use OTP consumed immediately
            self._otps.pop(rec.user_id, None)
            uid = rec.user_id
            history_snapshot = list(rec.password_history)

        for old_hash in history_snapshot:
            if verify_password(new_password, old_hash):
                raise AdminAuthError(400, "Cannot reuse your current or recently used password.")

        new_hash = hash_password(new_password)
        now_utc = datetime.now(timezone.utc)
        with self._lock:
            rec2 = self._users.get(uid)
            if rec2 is None:
                raise AdminAuthError(400, "Invalid or expired OTP.")
            rec2.password_hash = new_hash
            rec2.password_history.append(new_hash)
            rec2.password_history = rec2.password_history[-_PASSWORD_HISTORY_SIZE:]
            rec2.must_change_password = False
            rec2.password_changed_at = now_utc
            rec2.failed_attempts = 0
            rec2.locked_until_mono = 0.0
            stale_ip_locks = [fk for fk in self._ip_user_failures if fk[1] == uid]
            for fk in stale_ip_locks:
                self._ip_user_failures.pop(fk, None)
            self._revoke_user_sessions_unlocked(uid)
        return uid

    def reset_all(self) -> None:
        with self._lock:
            self._users.clear()
            self._sessions.clear()
            self._otps.clear()
            self._otp_rate.clear()
            self._ip_user_failures.clear()
            self._bootstrapped_from_env = False


_auth_store_instance: Optional[AdminAuthStore] = None
_auth_store_lock = threading.Lock()


def get_admin_auth_store() -> AdminAuthStore:
    global _auth_store_instance
    if _auth_store_instance is None:
        with _auth_store_lock:
            if _auth_store_instance is None:
                _auth_store_instance = AdminAuthStore()
    return _auth_store_instance


def role_metadata() -> List[Dict[str, Any]]:
    return [
        {
            "role": r.value,
            "label": ROLE_LABELS[r],
            "permissions": list(ROLE_PERMISSIONS[r]),
        }
        for r in AdminAccessRole
    ]
