"""F4-1/F5-4/F5-6: parent CRUD of children and devices, pagination, device revocation."""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditLog, Child, Device, Parent
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
EMAIL_B = "nha.b@lab.example"


@pytest.fixture
def parents(make_parent: Callable[[str], Parent]) -> tuple[Parent, Parent]:
    return make_parent(EMAIL_A), make_parent(EMAIL_B)


@pytest.fixture
def as_a(client: TestClient, parents: tuple[Parent, Parent]) -> TestClient:
    token = login(client, EMAIL_A)
    client.headers["X-CSRF-Token"] = token
    return client


def _add_device(db: Session, child_id: int, label: str = "PC phòng khách") -> Device:
    device = Device(child_id=child_id, label=label, fingerprint_hash="f" * 64, refresh_hash="r")
    db.add(device)
    db.commit()
    return device


def _foreign_child(db: Session, parent: Parent) -> Child:
    child = Child(parent_id=parent.id, nickname_enc=b"x", age_band="6-11")
    db.add(child)
    db.commit()
    return child


def test_create_child_encrypts_nickname_and_audits(as_a: TestClient, db: Session) -> None:
    """F4-1/F5-5: tạo trẻ; biệt danh lưu mã hóa; audit không chứa biệt danh rõ."""
    r = as_a.post("/parent/children", json={"nickname": "  Bé   Na ", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["nickname"] == "Bé Na" and body["device_count"] == 0
    child = db.get(Child, body["id"])
    assert child is not None and "Bé Na".encode() not in child.nickname_enc
    audit = db.scalar(select(AuditLog).where(AuditLog.action == "child.create"))
    assert audit is not None and audit.child_id == child.id
    assert "Na" not in (audit.new_json or "")


@pytest.mark.parametrize(
    "payload",
    [
        {"nickname": "", "age_band": "6-11"},
        {"nickname": "   ", "age_band": "6-11"},
        {"nickname": "x" * 33, "age_band": "6-11"},
        {"nickname": "Bin", "age_band": "5-6"},
        {"nickname": "Bin", "age_band": "6-11", "full_name": "không cho phép"},
    ],
)
def test_create_child_validation(as_a: TestClient, payload: dict[str, str]) -> None:
    """NT2: chỉ nhận biệt danh ngắn + nhóm tuổi; trường lạ bị từ chối."""
    assert as_a.post("/parent/children", json=payload).status_code == 422


def test_one_parent_many_children_many_devices(as_a: TestClient, db: Session) -> None:
    """F4-1: 1 phụ huynh : n trẻ : m thiết bị."""
    ids = [
        as_a.post("/parent/children", json={"nickname": n, "age_band": "6-11"}).json()["id"]
        for n in ("Bin", "Na")
    ]
    _add_device(db, ids[0], "PC 1")
    _add_device(db, ids[0], "Laptop")
    _add_device(db, ids[1], "PC 2")
    children = as_a.get("/parent/children").json()["items"]
    assert [c["device_count"] for c in children] == [2, 1]
    assert as_a.get("/parent/devices").json()["total"] == 3
    assert as_a.get(f"/parent/devices?child_id={ids[0]}").json()["total"] == 2


def test_pagination(as_a: TestClient) -> None:
    """F4-1: danh sách trẻ phân trang; page_size bị giới hạn."""
    for i in range(5):
        as_a.post("/parent/children", json={"nickname": f"Bé {i}", "age_band": "6-11"})
    p1 = as_a.get("/parent/children?page=1&page_size=2").json()
    p3 = as_a.get("/parent/children?page=3&page_size=2").json()
    assert p1["total"] == 5 and len(p1["items"]) == 2 and len(p3["items"]) == 1
    assert [c["nickname"] for c in p1["items"]] == ["Bé 0", "Bé 1"]
    assert as_a.get("/parent/children?page_size=101").status_code == 422
    assert as_a.get("/parent/children?page=0").status_code == 422


def test_update_child_audits_without_plaintext(as_a: TestClient, db: Session) -> None:
    """F4-4: sửa trẻ ghi audit old/new; biệt danh chỉ ghi 'changed'."""
    cid = as_a.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()["id"]
    r = as_a.patch(f"/parent/children/{cid}", json={"nickname": "Bin Bon", "age_band": "12-15"})
    assert r.status_code == 200 and r.json()["nickname"] == "Bin Bon"
    audit = db.scalar(select(AuditLog).where(AuditLog.action == "child.update"))
    assert audit is not None
    assert json.loads(audit.old_json or "{}") == {"age_band": "6-11"}
    assert json.loads(audit.new_json or "{}") == {"age_band": "12-15", "nickname": "changed"}


def test_delete_child_cascades_but_audit_survives(as_a: TestClient, db: Session) -> None:
    """F4-4/D-011: xóa trẻ xóa thiết bị theo; dòng audit vẫn còn."""
    cid = as_a.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()["id"]
    _add_device(db, cid)
    assert as_a.delete(f"/parent/children/{cid}").status_code == 204
    db.expire_all()
    assert db.get(Child, cid) is None
    assert db.scalars(select(Device).where(Device.child_id == cid)).all() == []
    assert db.scalar(select(AuditLog).where(AuditLog.action == "child.delete")) is not None
    assert as_a.get(f"/parent/children/{cid}").status_code == 404


def test_remove_device_revokes(as_a: TestClient, db: Session) -> None:
    """F5-4: gỡ thiết bị → revoked_at được đặt, refresh token bị xóa ngay, có audit."""
    cid = as_a.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()["id"]
    device = _add_device(db, cid)
    assert as_a.delete(f"/parent/devices/{device.id}").status_code == 204
    db.expire_all()
    row = db.get(Device, device.id)
    assert row is not None and row.revoked_at is not None and row.refresh_hash is None
    assert as_a.get(f"/parent/devices/{device.id}").json()["revoked"] is True
    # idempotent: second removal is fine and does not add a second audit row
    assert as_a.delete(f"/parent/devices/{device.id}").status_code == 204
    audits = db.scalars(select(AuditLog).where(AuditLog.action == "device.revoke")).all()
    assert len(audits) == 1


def test_rename_device(as_a: TestClient, db: Session) -> None:
    """F4-1: đổi tên thiết bị, ghi audit."""
    cid = as_a.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()["id"]
    device = _add_device(db, cid)
    r = as_a.patch(f"/parent/devices/{device.id}", json={"label": "Laptop học"})
    assert r.status_code == 200 and r.json()["label"] == "Laptop học"


def test_idor_other_family(as_a: TestClient, db: Session, parents: tuple[Parent, Parent]) -> None:
    """F5-6: mọi thao tác trên trẻ/thiết bị của nhà B → 404, dữ liệu B không đổi."""
    child_b = _foreign_child(db, parents[1])
    dev_b = _add_device(db, child_b.id, "PC nhà B")
    assert as_a.get(f"/parent/children/{child_b.id}").status_code == 404
    assert as_a.patch(f"/parent/children/{child_b.id}", json={"age_band": "16-17"}).status_code == (
        404
    )
    assert as_a.delete(f"/parent/children/{child_b.id}").status_code == 404
    assert as_a.get(f"/parent/devices/{dev_b.id}").status_code == 404
    assert as_a.patch(f"/parent/devices/{dev_b.id}", json={"label": "x"}).status_code == 404
    assert as_a.delete(f"/parent/devices/{dev_b.id}").status_code == 404
    assert as_a.get(f"/parent/devices?child_id={child_b.id}").json()["total"] == 0
    assert as_a.get("/parent/children").json()["total"] == 0
    db.expire_all()
    still = db.get(Device, dev_b.id)
    assert still is not None and still.revoked_at is None and still.label == "PC nhà B"
    assert db.get(Child, child_b.id).age_band == "6-11"  # type: ignore[union-attr]


def test_writes_need_csrf_and_login(client: TestClient, parents: tuple[Parent, Parent]) -> None:
    """F5-2: không CSRF → 403; chưa đăng nhập → 401 khi đọc."""
    assert client.get("/parent/children").status_code == 401
    login(client, EMAIL_A)
    r = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"})
    assert r.status_code == 403
