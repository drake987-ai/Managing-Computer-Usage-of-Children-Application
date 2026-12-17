"""Enrollment codes and device tokens (P-1, F5-4, F5-5).

* Enrollment code: 8 characters from an alphabet without look-alikes (no 0/O/1/I), valid
  10 minutes, single use. Only its HMAC digest is stored (``enroll_code.code_hash``).
* Access token (15 min): ``v1.<payload>.<mac>`` where ``payload`` is base64url canonical
  JSON ``{typ, sub (device id), cid (child id), jti, iat, exp}`` and ``mac`` an
  HMAC-SHA256 under a key derived from ``OGK_HMAC_SECRET``. Stateless to verify; the
  server additionally checks ``token_revocation`` (jti) and ``device.revoked_at``.
* Refresh token: 32 random bytes; only its HMAC digest is stored (``device.refresh_hash``)
  and every refresh replaces it (rotation: the old refresh token stops working).

The token carries no personal data: only opaque ids and times (NT2).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.db.base import utcnow

ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I (P-1)
ENROLL_CODE_LEN = 8
ENROLL_TTL = timedelta(minutes=10)

ACCESS_TTL = timedelta(minutes=15)
TOKEN_VERSION = "v1"  # noqa: S105 - format tag, not a secret
TOKEN_TYPE_ACCESS = "access"  # noqa: S105 - claim value, not a secret
REFRESH_TOKEN_BYTES = 32
MAX_TOKEN_LEN = 1024

# Domain separation: the access-token MAC key is derived from OGK_HMAC_SECRET, so a digest
# stored in the DB (keyed_hash of a code or refresh token) can never be a valid token MAC.
_ACCESS_KEY_LABEL = b"ogk/device-access-token/v1"


class TokenError(ValueError):
    """Invalid or expired device token. ``code`` is the API error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


# --- enrollment codes -----------------------------------------------------------------


def new_enroll_code() -> str:
    return "".join(secrets.choice(ENROLL_ALPHABET) for _ in range(ENROLL_CODE_LEN))


def normalize_enroll_code(raw: str) -> str | None:
    """Upper-case, drop spaces/dashes the parent may have typed; None if not a valid code."""
    code = raw.replace(" ", "").replace("-", "").upper()
    if len(code) != ENROLL_CODE_LEN or any(c not in ENROLL_ALPHABET for c in code):
        return None
    return code


# --- access tokens --------------------------------------------------------------------


@dataclass(frozen=True)
class AccessClaims:
    device_id: str
    child_id: int
    jti: str
    issued_at: datetime
    expires_at: datetime


def _access_key(hmac_key: bytes) -> bytes:
    return hmac.new(hmac_key, _ACCESS_KEY_LABEL, hashlib.sha256).digest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_access_token(
    hmac_key: bytes, device_id: str, child_id: int, now: datetime | None = None
) -> tuple[str, AccessClaims]:
    now = (now or utcnow()).replace(microsecond=0)
    claims = AccessClaims(
        device_id=device_id,
        child_id=child_id,
        jti=uuid.uuid4().hex,
        issued_at=now,
        expires_at=now + ACCESS_TTL,
    )
    payload = json.dumps(
        {
            "typ": TOKEN_TYPE_ACCESS,
            "sub": device_id,
            "cid": child_id,
            "jti": claims.jti,
            "iat": int(now.timestamp()),
            "exp": int(claims.expires_at.timestamp()),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    signing_input = f"{TOKEN_VERSION}.{_b64e(payload)}"
    mac = hmac.new(_access_key(hmac_key), signing_input.encode("ascii"), hashlib.sha256)
    return f"{signing_input}.{_b64e(mac.digest())}", claims


def verify_access_token(hmac_key: bytes, token: str, now: datetime | None = None) -> AccessClaims:
    """Check format, MAC and expiry. Revocation is checked by the caller (needs the DB)."""
    invalid = TokenError("invalid_token", "Token không hợp lệ.")
    if not token or len(token) > MAX_TOKEN_LEN:
        raise invalid
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_VERSION:
        raise invalid
    signing_input = f"{parts[0]}.{parts[1]}"
    expected = hmac.new(_access_key(hmac_key), signing_input.encode("ascii"), hashlib.sha256)
    try:
        presented = _b64d(parts[2])
        if not hmac.compare_digest(expected.digest(), presented):
            raise invalid
        data = json.loads(_b64d(parts[1]))
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise invalid from exc
    try:
        if data["typ"] != TOKEN_TYPE_ACCESS:
            raise invalid
        claims = AccessClaims(
            device_id=str(data["sub"]),
            child_id=int(data["cid"]),
            jti=str(data["jti"]),
            issued_at=datetime.fromtimestamp(int(data["iat"]), tz=UTC),
            expires_at=datetime.fromtimestamp(int(data["exp"]), tz=UTC),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise invalid from exc
    if (now or utcnow()) >= claims.expires_at:
        raise TokenError("token_expired", "Token đã hết hạn, hãy làm mới.")
    return claims


# --- refresh tokens -------------------------------------------------------------------


def new_refresh_token() -> str:
    return secrets.token_urlsafe(REFRESH_TOKEN_BYTES)
