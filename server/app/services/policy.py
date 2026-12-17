"""Signed, immutable, versioned policies (F4-3, F2-4, D-003).

A policy row is never updated: a change is a new row with ``version = max + 1``.
``policy.body_json`` stores the *whole signed document* (policy_id, version, child_id,
issued_at, set_by, body) as canonical JSON, so what the agent receives today is
byte-for-byte what was signed when the rule was set — renaming the parent later does not
invalidate old signatures, and ``set_by`` keeps showing who set that version (NT4).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.policy_schema import PolicyBody
from app.core.signing import canonical_json, sign_document
from app.db.base import utcnow
from app.db.models import Child, Parent, Policy
from app.services.audit import policy_changes, record_audit

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[1] / "data" / "default_policy_6_11.json"
SYSTEM_SET_BY = "Mặc định của ứng dụng"


def iso_utc(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_policy_body() -> PolicyBody:
    """F2-4: default rules for 6–11 year olds (also the starting point for other ages)."""
    return PolicyBody.model_validate_json(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))


def latest_policy(db: Session, child_id: int) -> Policy | None:
    return db.scalars(
        select(Policy).where(Policy.child_id == child_id).order_by(Policy.version.desc()).limit(1)
    ).first()


def create_policy(
    db: Session,
    key: Ed25519PrivateKey,
    *,
    child: Child,
    body: PolicyBody,
    parent: Parent | None,
    ip: str | None = None,
    now: datetime | None = None,
) -> Policy:
    """Sign and store a new version for ``child``. Caller checks ownership and commits.

    ``parent`` None = created by the system (default policy); ``set_by`` then says so.
    """
    now = (now or utcnow()).replace(microsecond=0)
    previous = latest_policy(db, child.id)
    current = previous.version if previous is not None else None
    version = (current or 0) + 1
    wire_body = body.to_wire()
    policy = Policy(
        child_id=child.id,
        version=version,
        body_json="{}",
        signature="",
        created_by=parent.id if parent is not None else None,
        created_at=now,
    )
    db.add(policy)
    db.flush()  # policy.id is part of the signed document (events reference it)
    document: dict[str, Any] = {
        "policy_id": policy.id,
        "version": version,
        "child_id": child.id,
        "issued_at": iso_utc(now),
        "set_by": parent.display_name if parent is not None else SYSTEM_SET_BY,
        "body": wire_body,
    }
    old_values: dict[str, Any] = {}
    new_values: dict[str, Any] = {}
    if previous is not None:  # F4-4: old & new value of every rule that changed
        old_values, new_values = policy_changes(json.loads(previous.body_json)["body"], wire_body)
    policy.signature = sign_document(key, document)
    policy.body_json = canonical_json(document).decode("utf-8")
    record_audit(
        db,
        actor_type="parent" if parent is not None else "system",
        actor_id=parent.id if parent is not None else None,
        ip=ip,
        action="policy.create",
        target_type="policy",
        target_id=policy.id,
        child_id=child.id,
        old=None if previous is None else {"version": current, "changes": old_values},
        new={"version": version, "changes": new_values} if previous else {"version": version},
    )
    db.flush()
    return policy


def signed_document(policy: Policy) -> dict[str, Any]:
    """The wire format of ``GET /api/v1/policy``: the stored document plus ``sig``."""
    document: dict[str, Any] = json.loads(policy.body_json)
    document["sig"] = policy.signature
    return document


def policy_body(policy: Policy) -> PolicyBody:
    return PolicyBody.model_validate(json.loads(policy.body_json)["body"])
