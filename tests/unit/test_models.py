"""Tests for the server data model (F4-1, F3-1, F4-3) and SQLite session setup."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import EVENT_TYPES, Child, Device, Event, Parent, Policy
from app.db.session import make_engine, make_session_factory

# F3-1 field list + technical columns (surrogate id, idempotency key for P-4).
F3_1_FIELDS = {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    eng = make_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    with make_session_factory(engine)() as s:
        yield s


def _family(session: Session) -> tuple[Parent, Child, Device]:
    parent = Parent(email="me@example.test", password_hash="x", display_name="Mẹ Lan")
    child = Child(nickname_enc=b"\x00enc", age_band="6-11")
    device = Device(label="Máy học", fingerprint_hash="f" * 64)
    child.devices.append(device)
    parent.children.append(child)
    session.add(parent)
    session.commit()
    return parent, child, device


def test_sqlite_pragmas(engine: Engine) -> None:
    """F4-1/D-2: SQLite chạy WAL và bật ràng buộc khóa ngoại."""
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA journal_mode")).scalar() == "wal"
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_parent_child_device_roundtrip(session: Session) -> None:
    """F4-1: 1 phụ huynh : n trẻ : m thiết bị — tạo và đọc lại được."""
    parent, _, _ = _family(session)
    second = Child(nickname_enc=b"\x01", age_band="6-11")
    second.devices.extend(
        [Device(label="A", fingerprint_hash="a"), Device(label="B", fingerprint_hash="b")]
    )
    parent.children.append(second)
    session.commit()
    session.expunge_all()

    loaded = session.scalars(select(Parent).where(Parent.email == "me@example.test")).one()
    assert len(loaded.children) == 2
    assert sorted(len(c.devices) for c in loaded.children) == [1, 2]
    device_ids = [d.id for c in loaded.children for d in c.devices]
    assert all(len(d) == 36 for d in device_ids)  # uuid4
    assert loaded.created_at.tzinfo is not None


def test_datetimes_are_stored_and_returned_in_utc(session: Session) -> None:
    """M6: ARCH §7: thời gian lưu UTC; datetime không múi giờ bị từ chối."""
    _, _, device = _family(session)
    device.last_seen_at = datetime(2026, 12, 14, 15, 0, tzinfo=timezone(timedelta(hours=7)))
    session.commit()
    session.expire_all()
    assert device.last_seen_at == datetime(2026, 12, 14, 8, 0, tzinfo=UTC)

    device.last_seen_at = datetime(2026, 12, 14, 8, 0)  # naive
    with pytest.raises(StatementError):
        session.commit()


def test_event_columns_match_f3_1(engine: Engine) -> None:
    """F3-1: bảng event chỉ có đúng các trường đặc tả (+ id, idempotency_key kỹ thuật)."""
    columns = {c["name"] for c in inspect(engine).get_columns("event")}
    assert columns == F3_1_FIELDS | {"id", "idempotency_key"}


def _event(child: Child, device: Device, **kw: object) -> Event:
    values: dict[str, object] = {
        "ts": datetime.now(UTC),
        "device_id": device.id,
        "child_id": child.id,
        "type": "blocked_domain",
        "subject": "example-blocked.test",
        "duration_sec": 0,
        "idempotency_key": "k1",
    }
    values.update(kw)
    return Event(**values)


def test_event_type_must_be_in_enum(session: Session) -> None:
    """F3-1: type ngoài tập cho phép bị DB từ chối."""
    _, child, device = _family(session)
    for t in EVENT_TYPES:
        session.add(_event(child, device, type=t, idempotency_key=t))
    session.commit()
    session.add(_event(child, device, type="keystroke", idempotency_key="bad"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_event_idempotency_unique_per_device(session: Session) -> None:
    """P-4: cùng (device_id, idempotency_key) không được ghi hai lần."""
    _, child, device = _family(session)
    session.add(_event(child, device))
    session.commit()
    session.add(_event(child, device))
    with pytest.raises(IntegrityError):
        session.commit()


def test_policy_version_unique_per_child(session: Session) -> None:
    """F4-3: mỗi trẻ có version policy duy nhất (sửa = tạo version mới)."""
    parent, child, _ = _family(session)
    session.add(
        Policy(child_id=child.id, version=1, body_json="{}", signature="s", created_by=parent.id)
    )
    session.commit()
    session.add(Policy(child_id=child.id, version=1, body_json="{}", signature="s"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_foreign_keys_enforced(session: Session) -> None:
    """F4-1: thiết bị phải thuộc một trẻ tồn tại."""
    session.add(Device(child_id=999, label="x", fingerprint_hash="x"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_deleting_child_cascades_to_devices_and_events(session: Session) -> None:
    """F3-4: xóa trẻ xóa luôn thiết bị và sự kiện liên quan."""
    _, child, device = _family(session)
    session.add(_event(child, device))
    session.commit()
    session.delete(child)
    session.commit()
    assert session.scalars(select(Device)).all() == []
    assert session.scalars(select(Event)).all() == []
