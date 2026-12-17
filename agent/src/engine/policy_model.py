"""Signed policy documents as the agent sees them (F4-3, D-003, D-018).

`GET /api/v1/policy` returns `{policy_id, version, child_id, issued_at, set_by, body, sig}`. The
Ed25519 signature covers the canonical JSON of every field except `sig` (PROTOCOL "Chính sách").
`verify_signed_policy` is the only way to turn a received/cached document into a `SignedPolicy`,
so nothing downstream can act on an unverified rule.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REQUIRED_FIELDS = ("policy_id", "version", "child_id", "set_by", "body", "sig")
REQUIRED_BODY = ("timezone", "quota", "schedule", "warnings_min", "grace_sec", "offline")


class PolicyRejected(ValueError):  # noqa: N818 — reads as "policy rejected: <reason>"
    """A policy the agent must not apply. `reason` is a short code for logs/heartbeat."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def canonical_json(obj: Any) -> bytes:
    """Same bytes the server signs: sorted keys, no spaces, UTF-8 (PROTOCOL)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


@dataclass(frozen=True)
class SignedPolicy:
    policy_id: int
    version: int
    child_id: int
    set_by: str  # parent display name at signing time — shown with every block (NT4)
    body: Mapping[str, Any] = field(repr=False)
    document_json: str = field(repr=False)  # canonical signed bytes (without sig)
    sig: str = field(repr=False)


def _int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyRejected("malformed", f"{name} phải là số nguyên dương")
    return value


def verify_signed_policy(
    signed: Mapping[str, Any], verify_key_b64: str | None, child_id: int
) -> SignedPolicy:
    """Check signature, owner and shape; raise `PolicyRejected` otherwise. Never trusts input."""
    if not verify_key_b64:
        # Fail closed: a dev server without a signing key cannot push rules to agents.
        raise PolicyRejected("no_verify_key", "chưa có khóa kiểm chữ ký từ lúc ghép đôi")
    if not isinstance(signed, Mapping):
        raise PolicyRejected("malformed", "không phải đối tượng JSON")
    missing = [k for k in REQUIRED_FIELDS if k not in signed]
    if missing:
        raise PolicyRejected("malformed", f"thiếu {missing}")
    unsigned = {k: v for k, v in signed.items() if k != "sig"}
    document = canonical_json(unsigned)
    try:
        sig = base64.b64decode(signed["sig"], validate=True)
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(verify_key_b64, validate=True))
        key.verify(sig, document)
    except (InvalidSignature, binascii.Error, TypeError, ValueError) as exc:
        detail = "chữ ký không hợp lệ — luật có thể đã bị sửa"
        raise PolicyRejected("bad_signature", detail) from exc
    # Only checked after the signature: these values are now known to come from the server.
    version = _int(signed["version"], "version")
    owner = _int(signed["child_id"], "child_id")
    if owner != child_id:
        raise PolicyRejected("wrong_child", f"luật của trẻ {owner}, máy này của trẻ {child_id}")
    body = signed["body"]
    if not isinstance(body, Mapping) or any(k not in body for k in REQUIRED_BODY):
        raise PolicyRejected("malformed", "nội dung luật thiếu trường bắt buộc")
    if not isinstance(signed["set_by"], str) or not signed["set_by"]:
        raise PolicyRejected("malformed", "thiếu người đặt luật (NT4)")
    return SignedPolicy(
        policy_id=_int(signed["policy_id"], "policy_id"),
        version=version,
        child_id=owner,
        set_by=signed["set_by"],
        body=body,
        document_json=document.decode("utf-8"),
        sig=signed["sig"],
    )


def signed_from_cache(document_json: str, sig: str) -> dict[str, Any]:
    """Rebuild the wire document from a cache row, to verify it again."""
    doc = json.loads(document_json)
    if not isinstance(doc, dict):
        raise PolicyRejected("malformed", "bản cache hỏng")
    doc["sig"] = sig
    return doc
