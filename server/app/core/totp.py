"""RFC 6238 TOTP (Time-Based One-Time Password) helper — optional 2FA (F5 bonus).

Uses only Python's standard library (``base64``, ``hashlib``, ``hmac``, ``secrets``, ``struct``)
so no third-party dependency is added. Compatible with standard authenticator apps
(Google Authenticator, Aegis, Bitwarden, FreeOTP: SHA-1, 6 digits, 30-second step).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_DIGITS = 6
TOTP_PERIOD_S = 30
TOTP_SECRET_BYTES = 20  # 160-bit secret per RFC 4226 / RFC 6238 recommendation
TOTP_ISSUER = "OpenGuard Kids"


def generate_secret() -> str:
    """Return a random unpadded Base32-encoded 160-bit secret."""
    return base64.b32encode(secrets.token_bytes(TOTP_SECRET_BYTES)).decode("ascii").rstrip("=")


def normalize_secret(secret: str) -> bytes:
    """Decode a Base32 TOTP secret (ignoring spaces/hyphens/case); raise ValueError if invalid."""
    cleaned = "".join(secret.strip().upper().replace("-", "").split())
    if len(cleaned) < 16:
        raise ValueError("Mã bí mật TOTP quá ngắn.")
    pad = (-len(cleaned)) % 8
    try:
        raw = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Mã bí mật TOTP không đúng định dạng Base32.") from exc
    if len(raw) < 10:
        raise ValueError("Mã bí mật TOTP không đủ độ dài.")
    return raw


def _hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def totp_code(
    secret: str,
    *,
    for_time: float | None = None,
    period: int = TOTP_PERIOD_S,
    digits: int = TOTP_DIGITS,
) -> str:
    """Generate the 6-digit TOTP code for ``for_time`` (default: current Unix timestamp)."""
    key = normalize_secret(secret)
    ts = time.time() if for_time is None else for_time
    counter = int(ts // period)
    return _hotp(key, counter, digits=digits)


def verify_totp(
    secret: str,
    code: str,
    *,
    for_time: float | None = None,
    window: int = 1,
    period: int = TOTP_PERIOD_S,
    digits: int = TOTP_DIGITS,
) -> bool:
    """Constant-time verification of a 6-digit TOTP code within ``±window`` time steps."""
    cleaned = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(cleaned) != digits:
        return False
    try:
        key = normalize_secret(secret)
    except ValueError:
        return False
    ts = time.time() if for_time is None else for_time
    base_counter = int(ts // period)
    matched = False
    for delta in range(-window, window + 1):
        c = base_counter + delta
        if c < 0:
            continue
        expected = _hotp(key, c, digits=digits)
        if hmac.compare_digest(cleaned, expected):
            matched = True
    return matched


def provisioning_uri(secret: str, account_email: str, *, issuer: str = TOTP_ISSUER) -> str:
    """Build an ``otpauth://totp/...`` URI compatible with authenticator apps."""
    cleaned = "".join(secret.strip().upper().replace("-", "").split())
    normalize_secret(cleaned)
    label = quote(f"{issuer}:{account_email.strip()}", safe=":@")
    iss = quote(issuer, safe="")
    return (
        f"otpauth://totp/{label}"
        f"?secret={cleaned}&issuer={iss}&algorithm=SHA1"
        f"&digits={TOTP_DIGITS}&period={TOTP_PERIOD_S}"
    )
