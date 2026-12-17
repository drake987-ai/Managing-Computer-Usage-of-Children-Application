"""F5-6: owner-scoped queries — family A never sees or reaches family B's rows (IDOR)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db import scoping
from app.db.base import Base, utcnow
from app.db.models import (
    AuditLog,
    Child,
    ChildRequest,
    Command,
    Device,
    Event,
    Parent,
    Policy,
)
from app.db.session import make_engine, make_session_factory


@dataclass
class Family:
    parent: Parent
    child: Child
    device: Device
    event: Event
    request: ChildRequest
    policy: Policy
    command: Command
    audit: AuditLog


def _family(db: Session, name: str) -> Family:
    parent = Parent(email=f"{name}@lab.example", password_hash="x", display_name=name)
    child = Child(parent=parent, nickname_enc=b"x", age_band="6-11")
    device = Device(child=child, label=f"PC-{name}", fingerprint_hash="f" * 64)
    db.add_all([parent, child, device])
    db.flush()
    event = Event(
        ts=utcnow(),
        device_id=device.id,
        child_id=child.id,
        type="app_start",
        subject="notepad.exe",
        idempotency_key=f"k-{name}",
    )
    request = ChildRequest(child_id=child.id, device_id=device.id, kind="more_time")
    policy = Policy(child_id=child.id, version=1, body_json="{}", signature="s")
    command = Command(device_id=device.id, type="lock_now")
    audit = AuditLog(
        actor_type="parent", actor_id=str(parent.id), action="policy.update", child_id=child.id
    )
    db.add_all([event, request, policy, command, audit])
    db.commit()
    return Family(parent, child, device, event, request, policy, command, audit)


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    eng = make_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    with make_session_factory(engine)() as s:
        yield s


@pytest.fixture
def families(db: Session) -> tuple[Family, Family]:
    return _family(db, "a"), _family(db, "b")


def test_list_queries_return_only_own_rows(db: Session, families: tuple[Family, Family]) -> None:
    """F5-6: mọi truy vấn danh sách lọc theo parent ngay trong SQL."""
    a, b = families
    pid = a.parent.id
    assert db.scalars(scoping.children_of(pid)).all() == [a.child]
    assert db.scalars(scoping.devices_of(pid)).all() == [a.device]
    assert db.scalars(scoping.events_of(pid)).all() == [a.event]
    assert db.scalars(scoping.requests_of(pid)).all() == [a.request]
    assert db.scalars(scoping.commands_of(pid)).all() == [a.command]
    assert db.scalars(scoping.audit_of(pid)).all() == [a.audit]
    assert db.scalars(scoping.policies_of(pid, a.child.id)).all() == [a.policy]


def test_filtering_by_foreign_child_returns_nothing(
    db: Session, families: tuple[Family, Family]
) -> None:
    """F5-6: truyền child_id của nhà khác vào bộ lọc → rỗng, không lộ dữ liệu."""
    a, b = families
    pid, foreign = a.parent.id, b.child.id
    assert db.scalars(scoping.devices_of(pid, foreign)).all() == []
    assert db.scalars(scoping.events_of(pid, foreign)).all() == []
    assert db.scalars(scoping.requests_of(pid, foreign)).all() == []
    assert db.scalars(scoping.policies_of(pid, foreign)).all() == []
    assert db.scalars(scoping.audit_of(pid, foreign)).all() == []
    assert db.scalars(scoping.commands_of(pid, b.device.id)).all() == []


def test_owned_by_lookups_refuse_foreign_ids(db: Session, families: tuple[Family, Family]) -> None:
    """F5-6: tra cứu theo id của nhà khác → None (route trả 404, không sửa được)."""
    a, b = families
    pid = a.parent.id
    assert scoping.child_owned_by(db, pid, a.child.id) is a.child
    assert scoping.child_owned_by(db, pid, b.child.id) is None
    assert scoping.device_owned_by(db, pid, a.device.id) is a.device
    assert scoping.device_owned_by(db, pid, b.device.id) is None
    assert scoping.request_owned_by(db, pid, b.request.id) is None
    assert scoping.child_owned_by(db, pid, 999_999) is None


def test_audit_of_purged_child_still_visible_to_its_parent(
    db: Session, families: tuple[Family, Family]
) -> None:
    """F4-4/D-011: audit về trẻ đã xóa vẫn thuộc phạm vi của phụ huynh đã thực hiện."""
    a, b = families
    gone = AuditLog(
        actor_type="parent", actor_id=str(a.parent.id), action="child.purge", child_id=424242
    )
    db.add(gone)
    db.commit()
    assert gone in db.scalars(scoping.audit_of(a.parent.id)).all()
    assert gone not in db.scalars(scoping.audit_of(b.parent.id)).all()


def test_child_view_scope_is_one_child(db: Session, families: tuple[Family, Family]) -> None:
    """F5-6/NT5: child-view chỉ thấy dữ liệu của đúng một trẻ."""
    a, b = families
    cid = a.child.id
    assert db.scalars(scoping.child_view_events(cid)).all() == [a.event]
    assert db.scalars(scoping.child_view_audit(cid)).all() == [a.audit]
    assert db.scalars(scoping.child_view_requests(cid)).all() == [a.request]
    assert db.scalars(scoping.child_view_policy(cid)).all() == [a.policy]
