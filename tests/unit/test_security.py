"""F5-1: argon2id password hashing, password length policy, 15-minute lockout after 5 failures."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from passlib.hash import argon2
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.core import security
from app.core.security import (
    LOCKOUT_DURATION,
    MAX_FAILED_LOGINS,
    LoginStatus,
    PasswordPolicyError,
    authenticate_parent,
    hash_password,
    validate_password,
    verify_password,
)
from app.db.base import Base, utcnow
from app.db.models import Parent
from app.db.session import make_engine, make_session_factory

EMAIL = "phu.huynh@lab.example"
PASSWORD = "dung-mat-khau-01"


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    eng = make_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    with make_session_factory(engine)() as s:
        s.add(Parent(email=EMAIL, password_hash=hash_password(PASSWORD), display_name="PH"))
        s.commit()
        yield s


def _parent(session: Session) -> Parent:
    return session.query(Parent).filter_by(email=EMAIL).one()


def test_hash_is_argon2id_and_verifies() -> None:
    """F5-1: mật khẩu băm bằng argon2id, không lưu bản rõ."""
    h = hash_password(PASSWORD)
    assert h.startswith("$argon2id$")
    assert PASSWORD not in h
    assert verify_password(PASSWORD, h)[0]
    assert not verify_password("sai-mat-khau-01", h)[0]


def test_verify_rejects_malformed_hash() -> None:
    """F5-1: hash hỏng không gây lỗi 500, chỉ trả sai."""
    assert verify_password(PASSWORD, "not-a-hash") == (False, None)


def test_weak_hash_parameters_are_upgraded(session: Session) -> None:
    """F5-1: hash tham số cũ/yếu được băm lại khi đăng nhập đúng."""
    parent = _parent(session)
    parent.password_hash = argon2.using(type="ID", rounds=1, memory_cost=64, parallelism=1).hash(
        PASSWORD
    )
    old = parent.password_hash
    assert authenticate_parent(session, EMAIL, PASSWORD).status is LoginStatus.OK
    assert parent.password_hash != old
    assert verify_password(PASSWORD, parent.password_hash)[0]


@pytest.mark.parametrize("pw", ["", "123456789", "a" * 9])
def test_password_shorter_than_10_rejected(pw: str) -> None:
    """F5-1: mật khẩu < 10 ký tự bị từ chối."""
    with pytest.raises(PasswordPolicyError):
        validate_password(pw)
    with pytest.raises(PasswordPolicyError):
        hash_password(pw)


def test_password_length_bounds() -> None:
    """F5-1: đúng 10 ký tự hợp lệ; quá dài bị từ chối (chống DoS băm)."""
    validate_password("a" * 10)
    with pytest.raises(PasswordPolicyError):
        validate_password("a" * (security.MAX_PASSWORD_LEN + 1))


def test_login_ok_and_email_normalised(session: Session) -> None:
    """F5-1: đăng nhập đúng trả về parent; email không phân biệt hoa thường/khoảng trắng."""
    result = authenticate_parent(session, "  Phu.Huynh@LAB.example ", PASSWORD)
    assert result.status is LoginStatus.OK
    assert result.parent is not None and result.parent.email == EMAIL


def test_unknown_email_is_indistinguishable(session: Session) -> None:
    """F5-1: email không tồn tại trả cùng trạng thái với sai mật khẩu (chống dò tài khoản)."""
    assert authenticate_parent(session, "khong.co@lab.example", PASSWORD).status is (
        LoginStatus.INVALID
    )
    assert authenticate_parent(session, EMAIL, "sai-mat-khau-01").status is LoginStatus.INVALID


def test_lockout_after_5_failures_for_15_minutes(session: Session) -> None:
    """F5-1: sai 5 lần → khóa 15 phút; trong lúc khóa mật khẩu đúng cũng bị từ chối."""
    t0 = utcnow()
    for i in range(MAX_FAILED_LOGINS - 1):
        r = authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0 + timedelta(seconds=i))
        assert r.status is LoginStatus.INVALID
    r = authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0 + timedelta(seconds=5))
    assert r.status is LoginStatus.LOCKED
    assert r.locked_until == t0 + timedelta(seconds=5) + LOCKOUT_DURATION
    session.commit()

    during = t0 + timedelta(minutes=14, seconds=59)
    assert authenticate_parent(session, EMAIL, PASSWORD, now=during).status is LoginStatus.LOCKED

    after = t0 + timedelta(minutes=15, seconds=6)
    assert authenticate_parent(session, EMAIL, PASSWORD, now=after).status is LoginStatus.OK
    parent = _parent(session)
    assert parent.failed_logins == 0 and parent.locked_until is None


def test_attempts_during_lock_do_not_extend_it(session: Session) -> None:
    """F5-1: thử tiếp khi đang khóa không kéo dài thời gian khóa."""
    t0 = utcnow()
    for _ in range(MAX_FAILED_LOGINS):
        authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0)
    locked_until = _parent(session).locked_until
    for m in range(1, 10):
        authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0 + timedelta(minutes=m))
    assert _parent(session).locked_until == locked_until


def test_success_resets_failure_counter(session: Session) -> None:
    """F5-1: đăng nhập đúng xóa bộ đếm; 4 sai + 1 đúng + 4 sai không bị khóa."""
    t0 = utcnow()
    for _ in range(MAX_FAILED_LOGINS - 1):
        authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0)
    assert authenticate_parent(session, EMAIL, PASSWORD, now=t0).status is LoginStatus.OK
    for _ in range(MAX_FAILED_LOGINS - 1):
        r = authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0)
    assert r.status is LoginStatus.INVALID


def test_failures_after_lock_expiry_start_fresh(session: Session) -> None:
    """F5-1: hết khóa, 1 lần sai tiếp không khóa lại ngay."""
    t0 = utcnow()
    for _ in range(MAX_FAILED_LOGINS):
        authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=t0)
    later = t0 + LOCKOUT_DURATION + timedelta(seconds=1)
    r = authenticate_parent(session, EMAIL, "sai-mat-khau-01", now=later)
    assert r.status is LoginStatus.INVALID
    assert _parent(session).failed_logins == 1
