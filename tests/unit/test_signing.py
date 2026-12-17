"""D-003: agents receive only the Ed25519 public key used to verify policies."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.config import Settings
from app.core.signing import policy_verify_key_b64


def _settings(tmp_path: Path, key_path: Path | None) -> Settings:
    return Settings(
        _env_file=None,
        env="development",
        db_url=f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
        hmac_secret=base64.urlsafe_b64encode(os.urandom(32)).decode(),
        policy_signing_key_path=key_path,
    )


def test_policy_verify_key_is_public_part_only(tmp_path: Path) -> None:
    """D-003/F5-5: trả khóa công khai 32 byte; không lộ khóa riêng; None khi chưa cấu hình."""
    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "policy_signing.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    b64 = policy_verify_key_b64(_settings(tmp_path, pem))
    assert b64 is not None
    raw = base64.b64decode(b64)
    assert raw == key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    private_raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    assert raw != private_raw
    assert policy_verify_key_b64(_settings(tmp_path, None)) is None
