"""Ed25519 policy signing (D-003, F4-3).

The private key is a PEM file outside the repo (``OGK_POLICY_SIGNING_KEY_PATH``, F5-5).
Agents receive only the public key, at enrollment, and verify every policy with it.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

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


# --- signed documents (PROTOCOL "Chính sách") ------------------------------------------


def canonical_json(obj: Any) -> bytes:
    """The exact bytes that are signed: sorted keys, no spaces, UTF-8 (PROTOCOL)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sign_document(key: Ed25519PrivateKey, document: dict[str, Any]) -> str:
    """Base64 Ed25519 signature over the canonical JSON of ``document`` (without ``sig``)."""
    if "sig" in document:
        raise ValueError("document đã có trường sig")
    return base64.b64encode(key.sign(canonical_json(document))).decode("ascii")


def verify_document(public_key_b64: str, signed: dict[str, Any]) -> bool:
    """What an agent does (F4-3): verify ``sig`` over every other field. Never raises."""
    try:
        sig = base64.b64decode(signed["sig"], validate=True)
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        unsigned = {k: v for k, v in signed.items() if k != "sig"}
        public.verify(sig, canonical_json(unsigned))
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False
    return True


def signing_key_from_settings(settings: Settings) -> Ed25519PrivateKey:
    if settings.policy_signing_key_path is None:
        raise RuntimeError(
            "OGK_POLICY_SIGNING_KEY_PATH chưa được cấu hình (chạy server/scripts/gen_secrets.py)"
        )
    return load_signing_key(settings.policy_signing_key_path)
