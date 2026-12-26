"""Customer authentication store completely isolated from AdminAuthStore.

Uses separate cookie (`cs_user_session`), separate CSRF header (`X-User-CSRF`), and separate
in-memory user/session maps so a customer token can NEVER grant access to `/api/v1/admin/*`.
"""

import hashlib
import hmac
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.admin.auth import (
    _DUMMY_HASH,
    _LOCKOUT_SECONDS,
    _MAX_GLOBAL_IDENTIFIER_FAILURES,
    _MAX_LOGIN_FAILURES,
    _MAX_SESSIONS,
    _MAX_TRACKER_KEYS,
    _MAX_USERS,
    classify_identifier,
    hash_password,
    mask_identifier,
    normalize_email,
    normalize_phone,
    validate_password_strength,
    verify_password,
)
from app.admin.models import _reject_raw_pan
from app.admin.oauth import PROVIDER_LABELS, OAuthIdentity
from app.core.config import get_settings

USER_SESSION_COOKIE = "cs_user_session"
USER_CSRF_HEADER = "X-User-CSRF"


class CustomerAuthError(Exception):
    def __init__(self, status_code: int, message: str, *, code: str = "") -> None:
        self.status_code = status_code
        self.message = message
        self.code = code
        super().__init__(message)


class CustomerPublic(BaseModel):
    user_id: str
    display_name: str
    email: Optional[str] = None
    email_verified: bool = False
    email_mutable: bool = False
    phone_masked: Optional[str] = None
    has_password: bool = False
    auth_providers: List[str] = Field(default_factory=list)
    created_at: datetime
    last_login_at: Optional[datetime] = None


class CustomerPhoneUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phone: str = Field(..., min_length=7, max_length=24)

    @field_validator("phone")
    @classmethod
    def check_phone(cls, v: str) -> str:
        norm = normalize_phone(v)
        if not norm:
            raise ValueError("Provide a valid phone number.")
        return norm


class CustomerChangePasswordRequest(BaseModel):
    current_password: Optional[str] = Field(default=None, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)
    confirm_password: str = Field(..., min_length=1, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_pw(cls, v: str) -> str:
        return validate_password_strength(v)

    @model_validator(mode="after")
    def check_confirm_match(self) -> "CustomerChangePasswordRequest":
        if not hmac.compare_digest(self.new_password, self.confirm_password):
            raise ValueError("New passwords do not match.")
        if self.current_password and hmac.compare_digest(self.current_password, self.new_password):
            raise ValueError("New password must be different from your current password.")
        return self


class CustomerRegisterRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=80)
    email: Optional[str] = Field(default=None, max_length=160)
    phone: Optional[str] = Field(default=None, max_length=24)
    password: str = Field(..., min_length=12, max_length=128)
    confirm_password: Optional[str] = Field(default=None, max_length=128)
    accepted_terms: bool = Field(...)
    captcha_token: Optional[str] = Field(default=None, max_length=4096)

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

    @field_validator("accepted_terms")
    @classmethod
    def check_terms(cls, v: bool) -> bool:
        if not v:
            raise ValueError("Please accept the terms and privacy notice.")
        return v

    @model_validator(mode="after")
    def check_confirm_password(self) -> "CustomerRegisterRequest":
        if self.confirm_password is not None and not hmac.compare_digest(
            self.password, self.confirm_password
        ):
            raise ValueError("Passwords do not match.")
        return self


class CustomerLoginRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)
    captcha_token: Optional[str] = Field(default=None, max_length=4096)


class _CustomerRecord:
    def __init__(
        self,
        *,
        user_id: str,
        display_name: str,
        email: Optional[str],
        phone: Optional[str],
        password_hash: Optional[str],
        email_verified: bool = False,
        linked_providers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.user_id = user_id
        self.display_name = display_name
        self.email = email
        self.phone = phone
        self.password_hash = password_hash
        self.email_verified = email_verified
        self.linked_providers: Dict[str, str] = dict(linked_providers or {})
        self.created_at = datetime.now(timezone.utc)
        self.last_login_at: Optional[datetime] = None
        self.failed_attempts = 0
        self.locked_until_mono = 0.0

    def to_public(self) -> CustomerPublic:
        methods: List[str] = []
        if self.password_hash:
            methods.append("password")
        methods.extend(sorted(self.linked_providers.keys()))
        return CustomerPublic(
            user_id=self.user_id,
            display_name=self.display_name,
            email=self.email,
            email_verified=self.email_verified,
            phone_masked=mask_identifier("phone", self.phone) if self.phone else None,
            has_password=bool(self.password_hash),
            auth_providers=methods,
            created_at=self.created_at,
            last_login_at=self.last_login_at,
        )


class _CustomerSession:
    def __init__(self, *, user_id: str, csrf_token: str, expires_at_mono: float) -> None:
        self.user_id = user_id
        self.csrf_token = csrf_token
        self.expires_at_mono = expires_at_mono


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class CustomerAuthStore:
    """Thread-safe customer identity and session store."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._users: Dict[str, _CustomerRecord] = {}
        self._sessions: Dict[str, _CustomerSession] = {}
        self._ip_user_failures: Dict[Tuple[str, str], Tuple[int, float]] = {}

    def _prune_unlocked(self, now_mono: float) -> None:
        if len(self._sessions) >= _MAX_SESSIONS:
            expired = [k for k, s in self._sessions.items() if s.expires_at_mono <= now_mono]
            for k in expired:
                self._sessions.pop(k, None)
            while len(self._sessions) >= _MAX_SESSIONS:
                self._sessions.pop(next(iter(self._sessions)), None)
        if len(self._ip_user_failures) >= _MAX_TRACKER_KEYS:
            stale = [
                k
                for k, (cnt, lock_until) in self._ip_user_failures.items()
                if lock_until <= now_mono and cnt == 0
            ]
            for fk in stale:
                self._ip_user_failures.pop(fk, None)
            while len(self._ip_user_failures) >= _MAX_TRACKER_KEYS:
                self._ip_user_failures.pop(next(iter(self._ip_user_failures)), None)

    def _find_unlocked(self, kind: str, norm_val: str) -> Optional[_CustomerRecord]:
        for rec in self._users.values():
            if kind == "email" and rec.email == norm_val:
                return rec
            if kind == "phone" and rec.phone == norm_val:
                return rec
        return None

    def register(self, req: CustomerRegisterRequest) -> Tuple[str, str, CustomerPublic]:
        if not req.email and not req.phone:
            raise CustomerAuthError(422, "Provide at least an email address or a phone number.")
        pw_hash = hash_password(req.password)
        with self._lock:
            self._prune_unlocked(time.monotonic())
            if len(self._users) >= _MAX_USERS:
                raise CustomerAuthError(503, "Registration capacity limit reached.")
            if req.email and self._find_unlocked("email", req.email) is not None:
                raise CustomerAuthError(409, "An account with this email already exists.")
            if req.phone and self._find_unlocked("phone", req.phone) is not None:
                raise CustomerAuthError(409, "An account with this phone number already exists.")
            uid = f"usr-{uuid.uuid4().hex[:10]}"
            rec = _CustomerRecord(
                user_id=uid,
                display_name=req.display_name,
                email=req.email,
                phone=req.phone,
                password_hash=pw_hash,
            )
            rec.last_login_at = datetime.now(timezone.utc)
            self._users[uid] = rec
            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ttl = get_settings().user_session_ttl_seconds
            self._sessions[_hash_token(raw_token)] = _CustomerSession(
                user_id=uid,
                csrf_token=csrf_token,
                expires_at_mono=time.monotonic() + ttl,
            )
            return raw_token, csrf_token, rec.to_public()

    def authenticate(
        self, identifier: str, password: str, *, client_ip: str = "local"
    ) -> Tuple[str, str, CustomerPublic]:
        try:
            kind, norm_val = classify_identifier(identifier)
        except ValueError as exc:
            verify_password(password, _DUMMY_HASH)
            raise CustomerAuthError(401, "Invalid credentials.") from exc

        safe_ip = (client_ip or "local")[:64]
        now_mono = time.monotonic()
        is_locked = False
        with self._lock:
            rec = self._find_unlocked(kind, norm_val)
            if rec is None or rec.password_hash is None:
                pw_hash = _DUMMY_HASH
            else:
                _, ip_lock_until = self._ip_user_failures.get((safe_ip, rec.user_id), (0, 0.0))
                if ip_lock_until > now_mono or rec.locked_until_mono > now_mono:
                    is_locked = True
                    pw_hash = _DUMMY_HASH
                else:
                    pw_hash = rec.password_hash

        # Always run PBKDF2 even when locked/unknown/OAuth-only to eliminate timing oracle
        ok = verify_password(password, pw_hash)
        if is_locked:
            raise CustomerAuthError(
                429, "Account temporarily locked due to repeated failed attempts."
            )

        with self._lock:
            self._prune_unlocked(time.monotonic())
            rec = self._find_unlocked(kind, norm_val)
            if rec is None or rec.password_hash is None or not ok:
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
                raise CustomerAuthError(401, "Invalid credentials.")

            self._ip_user_failures.pop((safe_ip, rec.user_id), None)
            rec.failed_attempts = 0
            rec.locked_until_mono = 0.0
            rec.last_login_at = datetime.now(timezone.utc)
            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ttl = get_settings().user_session_ttl_seconds
            self._sessions[_hash_token(raw_token)] = _CustomerSession(
                user_id=rec.user_id,
                csrf_token=csrf_token,
                expires_at_mono=time.monotonic() + ttl,
            )
            return raw_token, csrf_token, rec.to_public()

    def oauth_authenticate(
        self, identity: OAuthIdentity, *, mode: str
    ) -> Tuple[str, str, CustomerPublic]:
        """Sign up or sign in via verified OAuth identity.

        Strict policy:
        - `mode="login"` succeeds ONLY if a matching account already exists (linked provider
          subject or verified email match). Never auto-creates accounts during sign-in.
        - `mode="signup"` refuses to overwrite/hijack an existing account with the same provider
          or email (`409`).
        """
        if mode not in ("login", "signup"):
            raise CustomerAuthError(400, "Invalid authentication mode.", code="oauth_failed")
        norm_email = normalize_email(identity.email)
        if not norm_email or not identity.email_verified:
            raise CustomerAuthError(
                403,
                "A verified email address from the provider is required.",
                code="email_unverified",
            )
        label = PROVIDER_LABELS.get(identity.provider, identity.provider)

        with self._lock:
            self._prune_unlocked(time.monotonic())
            by_provider = next(
                (
                    r
                    for r in self._users.values()
                    if r.linked_providers.get(identity.provider) == identity.subject
                ),
                None,
            )
            by_email = self._find_unlocked("email", norm_email)

            if mode == "login":
                target = by_provider
                if target is None and by_email is not None:
                    existing_sub = by_email.linked_providers.get(identity.provider)
                    if existing_sub and existing_sub != identity.subject:
                        raise CustomerAuthError(
                            409,
                            f"This email is already linked to another {label} account.",
                            code="provider_linked_other",
                        )
                    by_email.linked_providers[identity.provider] = identity.subject
                    by_email.email_verified = True
                    target = by_email
                if target is None:
                    raise CustomerAuthError(
                        404,
                        f"No account found for this {label} account. Please sign up first.",
                        code="account_not_found",
                    )
                target.last_login_at = datetime.now(timezone.utc)
            else:
                if by_provider is not None:
                    raise CustomerAuthError(
                        409,
                        f"An account linked to this {label} login already exists. Please sign in.",
                        code="account_exists",
                    )
                if by_email is not None:
                    raise CustomerAuthError(
                        409,
                        "An account with this email already exists. Please sign in instead.",
                        code="email_exists",
                    )
                if len(self._users) >= _MAX_USERS:
                    raise CustomerAuthError(
                        503, "Registration capacity limit reached.", code="oauth_failed"
                    )
                uid = f"usr-{uuid.uuid4().hex[:10]}"
                target = _CustomerRecord(
                    user_id=uid,
                    display_name=identity.display_name,
                    email=norm_email,
                    phone=None,
                    password_hash=None,
                    email_verified=True,
                    linked_providers={identity.provider: identity.subject},
                )
                target.last_login_at = datetime.now(timezone.utc)
                self._users[uid] = target

            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ttl = get_settings().user_session_ttl_seconds
            self._sessions[_hash_token(raw_token)] = _CustomerSession(
                user_id=target.user_id,
                csrf_token=csrf_token,
                expires_at_mono=time.monotonic() + ttl,
            )
            return raw_token, csrf_token, target.to_public()

    def get_user_by_id(self, user_id: str) -> Optional[CustomerPublic]:
        if not user_id:
            return None
        with self._lock:
            rec = self._users.get(user_id)
            return rec.to_public() if rec is not None else None

    def get_session(self, raw_token: str) -> Optional[Tuple[CustomerPublic, str]]:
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
            if rec is None:
                self._sessions.pop(th, None)
                return None
            return rec.to_public(), sess.csrf_token

    def change_password(
        self,
        user_id: str,
        *,
        current_password: Optional[str],
        new_password: str,
        current_raw_token: str = "",
        client_ip: str = "local",
    ) -> Tuple[str, str, CustomerPublic, int]:
        """Changes (or initially sets for OAuth-only accounts) the customer's password.

        - Enforces PBKDF2 verification and per-IP/global failure lockout on existing passwords.
        - Rejects reuse of the current password.
        - Revokes all other active sessions for this user and rotates the caller's session token.
        Returns (new_raw_token, new_csrf_token, public_user, revoked_other_sessions_count).
        """
        validate_password_strength(new_password)
        safe_ip = (client_ip or "local")[:64]
        now_mono = time.monotonic()
        is_locked = False
        has_existing_pw = False

        with self._lock:
            rec = self._users.get(user_id)
            if rec is None:
                raise CustomerAuthError(404, "Account not found.")
            has_existing_pw = bool(rec.password_hash)
            if has_existing_pw:
                _, ip_lock_until = self._ip_user_failures.get((safe_ip, rec.user_id), (0, 0.0))
                if ip_lock_until > now_mono or rec.locked_until_mono > now_mono:
                    is_locked = True
                    pw_hash = _DUMMY_HASH
                else:
                    pw_hash = rec.password_hash or _DUMMY_HASH
            else:
                pw_hash = _DUMMY_HASH

        if has_existing_pw:
            if not current_password:
                raise CustomerAuthError(422, "Current password is required.")
            ok = verify_password(current_password, pw_hash)
            if is_locked:
                raise CustomerAuthError(
                    429, "Account temporarily locked due to repeated failed attempts."
                )
            if not ok:
                with self._lock:
                    self._prune_unlocked(time.monotonic())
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
                        rec_f.failed_attempts += 1
                        if rec_f.failed_attempts >= _MAX_GLOBAL_IDENTIFIER_FAILURES:
                            rec_f.locked_until_mono = now2 + _LOCKOUT_SECONDS
                            rec_f.failed_attempts = 0
                raise CustomerAuthError(401, "Current password is incorrect.")
            if hmac.compare_digest(current_password, new_password):
                raise CustomerAuthError(
                    422, "New password must be different from your current password."
                )

        new_hash = hash_password(new_password)
        cur_th = _hash_token(current_raw_token) if current_raw_token else ""
        with self._lock:
            self._prune_unlocked(time.monotonic())
            rec_u = self._users.get(user_id)
            if rec_u is None:
                raise CustomerAuthError(404, "Account not found.")
            rec_u.password_hash = new_hash
            rec_u.failed_attempts = 0
            rec_u.locked_until_mono = 0.0
            self._ip_user_failures.pop((safe_ip, rec_u.user_id), None)

            # Revoke all existing sessions for this user (other devices + rotate current token)
            to_remove = [k for k, s in self._sessions.items() if s.user_id == user_id]
            other_revoked = 0
            for k in to_remove:
                self._sessions.pop(k, None)
                if k != cur_th:
                    other_revoked += 1

            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ttl = get_settings().user_session_ttl_seconds
            self._sessions[_hash_token(raw_token)] = _CustomerSession(
                user_id=user_id,
                csrf_token=csrf_token,
                expires_at_mono=time.monotonic() + ttl,
            )
            return raw_token, csrf_token, rec_u.to_public(), other_revoked

    def update_phone(self, user_id: str, phone: str) -> CustomerPublic:
        """Adds or updates a customer's unique phone number atomically.

        Rejects with 409 if another account currently holds the normalized phone number.
        Replaces any previous phone held by this user, freeing the old number immediately.
        """
        try:
            norm_phone = normalize_phone(phone)
        except ValueError as exc:
            raise CustomerAuthError(422, str(exc)) from exc
        if not norm_phone:
            raise CustomerAuthError(422, "Provide a valid phone number.")

        with self._lock:
            rec = self._users.get(user_id)
            if rec is None:
                raise CustomerAuthError(404, "Account not found.")
            holder = self._find_unlocked("phone", norm_phone)
            if holder is not None and holder.user_id != user_id:
                raise CustomerAuthError(
                    409,
                    "This phone number is already linked to another account. "
                    "Remove it from that account first.",
                )
            rec.phone = norm_phone
            return rec.to_public()

    def remove_phone(self, user_id: str) -> CustomerPublic:
        """Removes the customer's phone number, freeing it for other accounts.

        Blocks removal if phone is the account's sole sign-in identifier (no email/OAuth).
        """
        with self._lock:
            rec = self._users.get(user_id)
            if rec is None:
                raise CustomerAuthError(404, "Account not found.")
            if rec.phone is None:
                return rec.to_public()
            if not rec.email and not rec.linked_providers:
                raise CustomerAuthError(
                    409,
                    "Cannot remove your phone number because it is your only sign-in identifier.",
                )
            rec.phone = None
            return rec.to_public()

    def revoke_session(self, raw_token: str) -> None:
        if raw_token:
            with self._lock:
                self._sessions.pop(_hash_token(raw_token), None)

    def reset_all(self) -> None:
        with self._lock:
            self._users.clear()
            self._sessions.clear()
            self._ip_user_failures.clear()


_cust_store: Optional[CustomerAuthStore] = None
_cust_lock = threading.Lock()


def get_customer_auth_store() -> CustomerAuthStore:
    global _cust_store
    if _cust_store is None:
        with _cust_lock:
            if _cust_store is None:
                _cust_store = CustomerAuthStore()
    return _cust_store


def allowed_download_platforms(_sub_platform: str = "both") -> List[str]:
    """Every active subscription entitles the customer to both macOS and Windows downloads."""
    return ["macos", "windows"]
