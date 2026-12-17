"""Ed25519 policy-signing key (D-003). P1-T6 adds canonical JSON signing on top of this.

The private key is a PEM file outside the repo (``OGK_POLICY_SIGNING_KEY_PATH``, F5-5).
Agents receive only the public key, at enrollment, and verify every policy with it.
"""

from __future__ import annotations

import base64
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.config import Settings


def load_signing_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} không phải khóa riêng Ed25519")
    return key


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


def policy_verify_key_b64(settings: Settings) -> str | None:
    """Public key handed to agents; None when no key is configured (development only)."""
    if settings.policy_signing_key_path is None:
        return None
    return public_key_b64(load_signing_key(settings.policy_signing_key_path))
