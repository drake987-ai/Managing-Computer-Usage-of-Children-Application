"""Legal uninstall of the agent (F4-5, D-015): the parent's password, checked by the server.

The agent's service sends the password typed on the child's computer; the server checks it
against the parent who owns the device's child, with the same 5 wrong → 15 min lockout as the
dashboard login (F5-1). Both outcomes go to the audit log (``device.uninstall`` /
``device.uninstall_failed``), which the parent and the child can read (NT1: nothing hidden).
The password itself is never stored or logged.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core.security import is_locked, register_failure, register_success, verify_password
from app.db.models import Child, Device, Parent
from app.services.audit import record_audit


class UninstallStatus(enum.Enum):
    OK = "ok"
    WRONG_PASSWORD = "wrong_password"  # noqa: S105 — a status code, not a secret
    LOCKED = "locked"


@dataclass(frozen=True)
class UninstallResult:
    status: UninstallStatus


def verify_uninstall(
    db: Session, device: Device, password: str, ip: str | None = None
) -> UninstallResult:
    child = db.get(Child, device.child_id)
    parent = db.get(Parent, child.parent_id) if child is not None else None
    if parent is None:
        return UninstallResult(UninstallStatus.WRONG_PASSWORD)
    if is_locked(parent):
        return UninstallResult(UninstallStatus.LOCKED)
    ok, new_hash = verify_password(password, parent.password_hash)
    if not ok:
        register_failure(parent)
        record_audit(
            db,
            actor_type="device",
            actor_id=device.id,
            ip=ip,
            action="device.uninstall_failed",
            target_type="device",
            target_id=device.id,
            child_id=device.child_id,
        )
        return UninstallResult(UninstallStatus.WRONG_PASSWORD)
    if new_hash:
        parent.password_hash = new_hash
    register_success(parent)
    record_audit(
        db,
        actor_type="device",
        actor_id=device.id,
        ip=ip,
        action="device.uninstall",
        target_type="device",
        target_id=device.id,
        child_id=device.child_id,
    )
    return UninstallResult(UninstallStatus.OK)
