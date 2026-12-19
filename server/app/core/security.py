"""Parent password hashing, password policy and login lockout (F5-1).

* Hash: argon2id via passlib; hashes with outdated parameters are upgraded on login.
* Policy: at least ``MIN_PASSWORD_LEN`` characters (upper bound guards against hashing DoS).
* Lockout: after ``MAX_FAILED_LOGINS`` consecutive wrong passwords the account is locked for
  ``LOCKOUT_DURATION``. While locked, the password is not even checked, so guessing during the
  lock gains nothing. State lives in ``parent.failed_logins`` / ``parent.locked_until`` so it
  survives restarts. Per-IP rate limiting is separate (``app.core.ratelimit``).
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime, timedelta

from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import Parent

MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 256
MAX_FAILED_LOGINS = 5
LOCKOUT_DURATION = timedelta(minutes=15)

_pwd_context = CryptContext(schemes=["argon2"], deprecated="auto", argon2__type="ID")
# Verified against when the email is unknown, so both paths cost one argon2 verification
# (no account enumeration through response timing).
_DUMMY_HASH = _pwd_context.hash("ogk-dummy-password-for-timing")


class PasswordPolicyError(ValueError):
    """The password does not satisfy F5-1."""


def validate_password(password: str) -> None:
    """Raise ``PasswordPolicyError`` (message in Vietnamese, shown to the parent) if invalid."""
    if len(password) < MIN_PASSWORD_LEN:
        raise PasswordPolicyError(f"Mật khẩu phải có ít nhất {MIN_PASSWORD_LEN} ký tự.")
    if len(password) > MAX_PASSWORD_LEN:
        raise PasswordPolicyError(f"Mật khẩu không được dài quá {MAX_PASSWORD_LEN} ký tự.")


def hash_password(password: str) -> str:
    """Validate then hash with argon2id."""
    validate_password(password)
    return _pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> tuple[bool, str | None]:
    """Return ``(ok, new_hash)``; ``new_hash`` is set when the stored hash should be upgraded."""
    if len(password) > MAX_PASSWORD_LEN:
        return False, None
    try:
        return _pwd_context.verify_and_update(password, password_hash)
    except ValueError:  # malformed/unknown hash
        return False, None


def is_locked(parent: Parent, now: datetime | None = None) -> bool:
    now = now or utcnow()
    return parent.locked_until is not None and parent.locked_until > now


def register_failure(parent: Parent, now: datetime | None = None) -> None:
    """Count one wrong password; lock the account on the ``MAX_FAILED_LOGINS``-th."""
    now = now or utcnow()
    if parent.locked_until is not None and parent.locked_until <= now:
        # Previous lock expired: start a fresh window.
        parent.locked_until = None
        parent.failed_logins = 0
    parent.failed_logins = (parent.failed_logins or 0) + 1
    if parent.failed_logins >= MAX_FAILED_LOGINS:
        parent.locked_until = now + LOCKOUT_DURATION
        parent.failed_logins = 0


def register_success(parent: Parent) -> None:
    parent.failed_logins = 0
    parent.locked_until = None


class LoginStatus(enum.Enum):
    OK = "ok"
    INVALID = "invalid"  # unknown email or wrong password (indistinguishable to the caller)
    LOCKED = "locked"


@dataclass(frozen=True)
class LoginResult:
    status: LoginStatus
    parent: Parent | None = None
    locked_until: datetime | None = None


def authenticate_parent(
    session: Session,
    email: str,
    password: str,
    now: datetime | None = None,
    *,
    reset_on_success: bool = True,
) -> LoginResult:
    """Check credentials and update lockout state. The caller commits the session."""
    now = now or utcnow()
    parent = session.scalar(select(Parent).where(Parent.email == email.strip().lower()))
    if parent is None:
        verify_password(password, _DUMMY_HASH)
        return LoginResult(LoginStatus.INVALID)

    if is_locked(parent, now):
        return LoginResult(LoginStatus.LOCKED, locked_until=parent.locked_until)

    ok, new_hash = verify_password(password, parent.password_hash)
    if not ok:
        register_failure(parent, now)
        if is_locked(parent, now):
            return LoginResult(LoginStatus.LOCKED, locked_until=parent.locked_until)
        return LoginResult(LoginStatus.INVALID)

    if reset_on_success:
        register_success(parent)
    if new_hash is not None:
        parent.password_hash = new_hash
    return LoginResult(LoginStatus.OK, parent=parent)
