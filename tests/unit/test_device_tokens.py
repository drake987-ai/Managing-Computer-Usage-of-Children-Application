"""P-1/F5-4: enrollment codes and device access tokens (pure logic, no DB)."""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from app.core.device_tokens import (
    ACCESS_TTL,
    ENROLL_ALPHABET,
    ENROLL_CODE_LEN,
    TokenError,
    issue_access_token,
    new_enroll_code,
    new_refresh_token,
    normalize_enroll_code,
    verify_access_token,
)

KEY = os.urandom(32)
NOW = datetime(2026, 12, 17, 8, 0, tzinfo=UTC)


def test_enroll_code_shape() -> None:
    """P-1: mã 8 ký tự, không có ký tự dễ nhầm 0/O/1/I."""
    codes = {new_enroll_code() for _ in range(200)}
    assert len(codes) == 200
    for code in codes:
        assert len(code) == ENROLL_CODE_LEN
        assert set(code) <= set(ENROLL_ALPHABET)
    assert not set("0O1I") & set(ENROLL_ALPHABET)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("k7q2-m9xa", "K7Q2M9XA"),
        (" K7Q2 M9XA ", "K7Q2M9XA"),
        ("K7Q2M9X", None),  # too short
        ("K7Q2M9X0", None),  # look-alike digit not in the alphabet
        ("K7Q2M9XA1", None),
    ],
)
def test_normalize_enroll_code(raw: str, expected: str | None) -> None:
    """P-1: chuẩn hóa mã phụ huynh gõ (chữ thường, khoảng trắng, gạch)."""
    assert normalize_enroll_code(raw) == expected


def test_access_token_roundtrip_and_15_minute_expiry() -> None:
    """F5-4: access token sống 15 phút, mang device_id + child_id."""
    token, claims = issue_access_token(KEY, "dev-1", 7, NOW)
    assert claims.expires_at - claims.issued_at == ACCESS_TTL == timedelta(minutes=15)
    got = verify_access_token(KEY, token, NOW + timedelta(minutes=14, seconds=59))
    assert (got.device_id, got.child_id, got.jti) == ("dev-1", 7, claims.jti)
    with pytest.raises(TokenError) as exc:
        verify_access_token(KEY, token, NOW + ACCESS_TTL)
    assert exc.value.code == "token_expired"


def test_access_token_rejects_wrong_key_and_tampering() -> None:
    """F5-4: token bị sửa payload hoặc ký bằng khóa khác bị từ chối."""
    token, _ = issue_access_token(KEY, "dev-1", 7, NOW)
    with pytest.raises(TokenError, match="không hợp lệ"):
        verify_access_token(os.urandom(32), token, NOW)

    version, payload, mac = token.split(".")
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    data["cid"] = 8  # try to act as another child
    forged = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    for bad in (f"{version}.{forged}.{mac}", "v2." + token[3:], "garbage", "", "a.b.c"):
        with pytest.raises(TokenError) as exc:
            verify_access_token(KEY, bad, NOW)
        assert exc.value.code == "invalid_token"


def test_token_has_no_personal_data() -> None:
    """NT2: token chỉ chứa id mờ và thời gian."""
    token, _ = issue_access_token(KEY, "dev-1", 7, NOW)
    payload = token.split(".")[1]
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert set(data) == {"typ", "sub", "cid", "jti", "iat", "exp"}


def test_refresh_tokens_are_random() -> None:
    """F5-4: refresh token ngẫu nhiên, đủ dài."""
    a, b = new_refresh_token(), new_refresh_token()
    assert a != b and len(a) >= 43
