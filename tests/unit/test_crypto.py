"""F5-5: AES-GCM field encryption (key from env, tamper-evident) and keyed hashing."""

from __future__ import annotations

import base64
import os

import pytest

from app.core.config import Settings
from app.core.crypto import (
    NICKNAME,
    TOTP_FIELD,
    DecryptionError,
    FieldCipher,
    keyed_hash,
    keyed_hash_matches,
)


@pytest.fixture
def cipher() -> FieldCipher:
    return FieldCipher(os.urandom(32))


def test_roundtrip_unicode(cipher: FieldCipher) -> None:
    """F5-5: mã hóa/giải mã đúng, kể cả tiếng Việt có dấu."""
    blob = cipher.encrypt("Bé Na", NICKNAME)
    assert "Bé Na".encode() not in blob
    assert cipher.decrypt(blob, NICKNAME) == "Bé Na"


def test_random_nonce_each_time(cipher: FieldCipher) -> None:
    """F5-5: cùng giá trị → bản mã khác nhau (nonce ngẫu nhiên, không lộ trùng lặp)."""
    assert cipher.encrypt("Bin", NICKNAME) != cipher.encrypt("Bin", NICKNAME)


def test_tampered_blob_rejected(cipher: FieldCipher) -> None:
    """F5-5: sửa 1 bit bản mã → phát hiện (GCM tag)."""
    blob = bytearray(cipher.encrypt("Bin", NICKNAME))
    blob[-1] ^= 1
    with pytest.raises(DecryptionError):
        cipher.decrypt(bytes(blob), NICKNAME)


def test_wrong_key_rejected(cipher: FieldCipher) -> None:
    """F5-5: khóa khác không giải mã được."""
    blob = cipher.encrypt("Bin", NICKNAME)
    with pytest.raises(DecryptionError):
        FieldCipher(os.urandom(32)).decrypt(blob, NICKNAME)


def test_ciphertext_bound_to_column(cipher: FieldCipher) -> None:
    """F5-5: bản mã của cột này chép sang cột khác không giải mã được (AAD = tên cột)."""
    blob = cipher.encrypt("JBSWY3DPEHPK3PXP", TOTP_FIELD)
    with pytest.raises(DecryptionError):
        cipher.decrypt(blob, NICKNAME)


@pytest.mark.parametrize("blob", [b"", b"\x01short", b"\x02" + b"\x00" * 40])
def test_malformed_blob_rejected(cipher: FieldCipher, blob: bytes) -> None:
    """F5-5: blob sai định dạng/phiên bản → lỗi rõ ràng, không crash."""
    with pytest.raises(DecryptionError):
        cipher.decrypt(blob, NICKNAME)


def test_key_must_be_32_bytes() -> None:
    """F5-5: khóa AES-GCM phải đủ 32 byte."""
    with pytest.raises(ValueError):
        FieldCipher(b"short")


def test_key_comes_from_settings() -> None:
    """F5-5: khóa lấy từ biến môi trường OGK_AES_KEY; thiếu thì báo lỗi, không có khóa mặc định."""
    key = os.urandom(32)
    s = Settings(_env_file=None, aes_key=base64.urlsafe_b64encode(key).decode())
    blob = FieldCipher.from_settings(s).encrypt("Bin", NICKNAME)
    assert FieldCipher(key).decrypt(blob, NICKNAME) == "Bin"
    with pytest.raises(RuntimeError):
        FieldCipher.from_settings(Settings(_env_file=None))


def test_keyed_hash() -> None:
    """F5-5: bí mật thiết bị/mã ghép chỉ lưu dạng băm có khóa."""
    k = os.urandom(32)
    digest = keyed_hash(k, "K7Q2M9XA")
    assert len(digest) == 64 and "K7Q2M9XA" not in digest
    assert keyed_hash_matches(k, "K7Q2M9XA", digest)
    assert not keyed_hash_matches(k, "K7Q2M9XB", digest)
    assert not keyed_hash_matches(os.urandom(32), "K7Q2M9XA", digest)
