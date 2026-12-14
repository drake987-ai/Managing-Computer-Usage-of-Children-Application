"""Audit trail writer (F4-4, NT5). P1-T9 extends this with read APIs.

Never put personal content in ``old``/``new`` beyond what the change itself is about, and
never the plaintext of encrypted columns (nicknames are logged as "changed", not as text).
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import AuditLog


def record_audit(
    db: Session,
    *,
    actor_type: str,
    actor_id: str | int | None,
    action: str,
    ip: str | None = None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    child_id: int | None = None,
    old: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> AuditLog:
    row = AuditLog(
        actor_type=actor_type,
        actor_id=None if actor_id is None else str(actor_id),
        ip=ip,
        action=action,
        target_type=target_type,
        target_id=None if target_id is None else str(target_id),
        child_id=child_id,
        old_json=None if old is None else json.dumps(old, ensure_ascii=False, sort_keys=True),
        new_json=None if new is None else json.dumps(new, ensure_ascii=False, sort_keys=True),
    )
    db.add(row)
    return row
