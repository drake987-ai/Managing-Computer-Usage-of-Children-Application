"""Encryption of sensitive columns and keyed hashing of device secrets (F5-5).

Field encryption: AES-256-GCM, key from ``OGK_AES_KEY`` (never hardcoded).
Stored blob: ``version(1) || nonce(12) || ciphertext+tag(16)``. The column name is bound as
associated data, so a ciphertext copied from one column into another (e.g. a TOTP secret
pasted into ``child.nickname_enc``) fails to decrypt instead of leaking.

Keyed hashes (HMAC-SHA256 with ``OGK_HMAC_SECRET``) are used for one-time codes and device
refresh secrets: the DB stores only the digest; a leaked DB cannot be replayed.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import AES_KEY_BYTES, Settings

BLOB_VERSION = 1
NONCE_BYTES = 12
TAG_BYTES = 16

# Associated data per encrypted column.
NICKNAME = "child.nickname"
TOTP_FIELD = "parent.totp_secret"


class DecryptionError(ValueError):
    """Wrong key, wrong column, corrupted or tampered blob."""


class FieldCipher:
    def __init__(self, key: bytes) -> None:
        if len(key) != AES_KEY_BYTES:
            raise ValueError(f"Khóa AES phải dài {AES_KEY_BYTES} byte")
        self._aead = AESGCM(key)

    @classmethod
    def from_settings(cls, settings: Settings) -> FieldCipher:
        return cls(settings.aes_key_bytes)

    def encrypt(self, plaintext: str, field: str) -> bytes:
        nonce = os.urandom(NONCE_BYTES)  # random 96-bit nonce per value
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), field.encode("ascii"))
        return bytes([BLOB_VERSION]) + nonce + ct

    def decrypt(self, blob: bytes, field: str) -> str:
        if len(blob) < 1 + NONCE_BYTES + TAG_BYTES or blob[0] != BLOB_VERSION:
            raise DecryptionError("Dữ liệu mã hóa không hợp lệ")
        nonce, ct = blob[1 : 1 + NONCE_BYTES], blob[1 + NONCE_BYTES :]
        try:
            return self._aead.decrypt(nonce, ct, field.encode("ascii")).decode("utf-8")
        except InvalidTag as exc:
            raise DecryptionError("Không giải mã được (sai khóa hoặc dữ liệu bị sửa)") from exc


def keyed_hash(key: bytes, value: str) -> str:
    """HMAC-SHA256 hex digest (64 chars) of a secret value."""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def keyed_hash_matches(key: bytes, value: str, digest: str) -> bool:
    return hmac.compare_digest(keyed_hash(key, value), digest)
