"""Owner-scoped queries (F5-6): the only way dashboard code reaches family data.

Every function takes the *owner* (``parent_id`` from the server-side session, or the
``child_id`` bound to a child-view session) and filters on it **inside the SQL query**.
Never load a row by an id from the request and check ownership afterwards; call
``child_owned_by`` / ``device_owned_by`` etc., which return ``None`` for rows of another
family so the route answers 404 (not 403: do not reveal that the id exists).

Admins (D-013) get no bypass here: being an admin grants system operations only, never
another family's data.
"""

from __future__ import annotations

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.db.models import (
    AuditLog,
    Child,
    ChildRequest,
    Command,
    Device,
    Event,
    Policy,
)

# --- parent scope ---------------------------------------------------------------------


def children_of(parent_id: int) -> Select[tuple[Child]]:
    return select(Child).where(Child.parent_id == parent_id).order_by(Child.id)


def child_owned_by(db: Session, parent_id: int, child_id: int) -> Child | None:
    return db.scalar(children_of(parent_id).where(Child.id == child_id))


def devices_of(parent_id: int, child_id: int | None = None) -> Select[tuple[Device]]:
    stmt = select(Device).join(Child, Device.child_id == Child.id)
    stmt = stmt.where(Child.parent_id == parent_id)
    if child_id is not None:
        stmt = stmt.where(Device.child_id == child_id)
    return stmt.order_by(Device.child_id, Device.label)


def device_owned_by(db: Session, parent_id: int, device_id: str) -> Device | None:
    return db.scalar(devices_of(parent_id).where(Device.id == device_id))


def events_of(parent_id: int, child_id: int | None = None) -> Select[tuple[Event]]:
    stmt = select(Event).join(Child, Event.child_id == Child.id)
    stmt = stmt.where(Child.parent_id == parent_id)
    if child_id is not None:
        stmt = stmt.where(Event.child_id == child_id)
    return stmt.order_by(Event.ts.desc(), Event.id.desc())


def policies_of(parent_id: int, child_id: int) -> Select[tuple[Policy]]:
    return (
        select(Policy)
        .join(Child, Policy.child_id == Child.id)
        .where(Child.parent_id == parent_id, Policy.child_id == child_id)
        .order_by(Policy.version.desc())
    )


def requests_of(parent_id: int, child_id: int | None = None) -> Select[tuple[ChildRequest]]:
    stmt = select(ChildRequest).join(Child, ChildRequest.child_id == Child.id)
    stmt = stmt.where(Child.parent_id == parent_id)
    if child_id is not None:
        stmt = stmt.where(ChildRequest.child_id == child_id)
    return stmt.order_by(ChildRequest.created_at.desc(), ChildRequest.id.desc())


def request_owned_by(db: Session, parent_id: int, request_id: int) -> ChildRequest | None:
    return db.scalar(requests_of(parent_id).where(ChildRequest.id == request_id))


def commands_of(parent_id: int, device_id: str | None = None) -> Select[tuple[Command]]:
    stmt = (
        select(Command)
        .join(Device, Command.device_id == Device.id)
        .join(Child, Device.child_id == Child.id)
        .where(Child.parent_id == parent_id)
    )
    if device_id is not None:
        stmt = stmt.where(Command.device_id == device_id)
    return stmt.order_by(Command.id.desc())


def audit_of(parent_id: int, child_id: int | None = None) -> Select[tuple[AuditLog]]:
    """Audit rows about this parent's children, or written by this parent (F4-4).

    ``audit_log.child_id`` is not a FK (D-011), so rows of purged children are matched by
    the actor instead.
    """
    own_children = select(Child.id).where(Child.parent_id == parent_id)
    by_child = AuditLog.child_id.in_(own_children)
    by_actor = (AuditLog.actor_type == "parent") & (AuditLog.actor_id == str(parent_id))
    stmt = select(AuditLog).where(by_child | by_actor)
    if child_id is not None:
        stmt = stmt.where(AuditLog.child_id == child_id)
    return stmt.order_by(AuditLog.ts.desc(), AuditLog.id.desc())


# --- child-view scope (read-only, one child — NT5) ------------------------------------


def child_view_child(db: Session, child_id: int) -> Child | None:
    return db.get(Child, child_id)


def child_view_events(child_id: int) -> Select[tuple[Event]]:
    return select(Event).where(Event.child_id == child_id).order_by(Event.ts.desc())


def child_view_audit(child_id: int) -> Select[tuple[AuditLog]]:
    return (
        select(AuditLog)
        .where(AuditLog.child_id == child_id)
        .order_by(AuditLog.ts.desc(), AuditLog.id.desc())
    )


def child_view_requests(child_id: int) -> Select[tuple[ChildRequest]]:
    return (
        select(ChildRequest)
        .where(ChildRequest.child_id == child_id)
        .order_by(ChildRequest.created_at.desc())
    )


def child_view_policy(child_id: int) -> Select[tuple[Policy]]:
    return select(Policy).where(Policy.child_id == child_id).order_by(Policy.version.desc())
