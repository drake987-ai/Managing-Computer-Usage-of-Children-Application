"""Unit tests for RFC 6238 TOTP helper (F5 bonus)."""

from __future__ import annotations

import base64

import pytest

from app.core.totp import (
    generate_secret,
    normalize_secret,
    provisioning_uri,
    totp_code,
    verify_totp,
)

# RFC 6238 Appendix B SHA-1 test seed: ASCII "12345678901234567890"
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")


def test_rfc6238_known_vectors() -> None:
    """F5-1: Matches RFC 6238 Appendix B (6 rightmost digits of 8-digit SHA-1 vectors)."""
    assert totp_code(RFC_SECRET, for_time=59) == "287082"
    assert totp_code(RFC_SECRET, for_time=1111111109) == "081804"
    assert totp_code(RFC_SECRET, for_time=1234567890) == "005924"


def test_generate_and_verify_with_window() -> None:
    """F5-1: mã TOTP chấp nhận lệch ±1 bước 30 giây, lệch hơn thì từ chối."""
    secret = generate_secret()
    assert len(normalize_secret(secret)) == 20
    t0 = 1_700_000_000.0
    code = totp_code(secret, for_time=t0)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp(secret, code, for_time=t0)
    # Within ±1 time step (30s) is accepted; ±2 steps (60s) is rejected
    assert verify_totp(secret, code, for_time=t0 + 30)
    assert verify_totp(secret, code, for_time=t0 - 30)
    assert not verify_totp(secret, code, for_time=t0 + 65)
    assert not verify_totp(secret, "000000" if code != "000000" else "999999", for_time=t0)


def test_invalid_secret_rejected() -> None:
    """F5-1: secret TOTP sai định dạng bị từ chối."""
    with pytest.raises(ValueError):
        normalize_secret("short")
    with pytest.raises(ValueError):
        normalize_secret("not!valid!base32!!!!")
    assert not verify_totp("short", "123456")


def test_provisioning_uri_format() -> None:
    """F5-1: URI otpauth đúng định dạng để ứng dụng xác thực quét được."""
    uri = provisioning_uri(RFC_SECRET, "me.lan@demo.example")
    assert uri.startswith("otpauth://totp/")
    assert f"secret={RFC_SECRET}" in uri
    assert "issuer=OpenGuard%20Kids" in uri
    assert "digits=6&period=30" in uri
