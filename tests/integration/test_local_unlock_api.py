"""Parent sets the local unlock secret; only its argon2id hash reaches the signed policy (D-002)."""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditLog, Parent, Policy
from tests.integration.conftest import PARENT_PASSWORD, login

EMAIL = "nha.unlock@lab.example"
SECRET = "mo-khoa-tai-may-2026"


@pytest.fixture
def family(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int]:
    make_parent(EMAIL)
    client.headers["X-CSRF-Token"] = login(client, EMAIL)
    r = client.post("/parent/children", json={"nickname": "Su", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    return client, r.json()["id"]


def _set(parent: TestClient, child_id: int, password: str, secret: str):
    return parent.put(
        f"/parent/children/{child_id}/local-unlock",
        json={"password": password, "unlock_secret": secret},
    )


def _latest_doc(db: Session, child_id: int) -> dict:
    db.expire_all()
    row = db.scalars(
        select(Policy).where(Policy.child_id == child_id).order_by(Policy.version.desc())
    ).first()
    return json.loads(row.body_json)


def test_set_secret_signs_new_policy_with_hash_only(
    family: tuple[TestClient, int], db: Session
) -> None:
    """P-5, D-002: PH đặt mật khẩu mở khóa → policy mới đã ký chứa băm argon2id, không có bản rõ."""
    parent, child_id = family
    r = _set(parent, child_id, PARENT_PASSWORD, SECRET)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["version"] == 2 and out["local_unlock_set"] is True
    assert out["body"]["local_unlock_hash"] is None  # never returned to the browser
    doc = _latest_doc(db, child_id)
    secret_hash = doc["body"]["local_unlock_hash"]
    assert secret_hash.startswith("$argon2id$") and SECRET not in json.dumps(doc)
    assert PasswordHasher().verify(secret_hash, SECRET)  # what the agent will check offline
    got = parent.get(f"/parent/children/{child_id}/policy").json()
    assert got["local_unlock_set"] is True and got["body"]["local_unlock_hash"] is None


def test_audit_records_set_but_never_the_hash(family: tuple[TestClient, int], db: Session) -> None:
    """F4-4, D-002: audit ghi "đã đặt" — không ghi băm (đọc log không dò được mật khẩu)."""
    parent, child_id = family
    assert _set(parent, child_id, PARENT_PASSWORD, SECRET).status_code == 200
    db.expire_all()
    rows = db.scalars(select(AuditLog).where(AuditLog.action == "policy.create")).all()
    assert all("argon2" not in (r.new_json or "") + (r.old_json or "") for r in rows)
    new = json.loads(rows[-1].new_json)
    assert new["changes"] == {"local_unlock_hash": "đã đặt"}
    entries = parent.get("/parent/audit").json()["items"]
    assert all("argon2" not in json.dumps(e) for e in entries)


def test_policy_edit_keeps_secret_and_ignores_client_hash(
    family: tuple[TestClient, int], db: Session
) -> None:
    """P-5, D-002: sửa luật thường giữ nguyên băm; trình duyệt không tự đặt được băm."""
    parent, child_id = family
    assert _set(parent, child_id, PARENT_PASSWORD, SECRET).status_code == 200
    real = _latest_doc(db, child_id)["body"]["local_unlock_hash"]
    body = parent.get(f"/parent/children/{child_id}/policy").json()["body"]
    body["quota"]["weekday_min"] = 45
    forged = PasswordHasher().hash("hash-tu-trinh-duyet")
    body["local_unlock_hash"] = forged
    r = parent.post(f"/parent/children/{child_id}/policy", json=body)
    assert r.status_code == 201, r.text
    doc = _latest_doc(db, child_id)
    assert doc["body"]["local_unlock_hash"] == real
    assert doc["body"]["quota"]["weekday_min"] == 45


def test_wrong_account_password_refused(family: tuple[TestClient, int]) -> None:
    """F5-1: phải nhập lại mật khẩu đăng nhập; sai → 403, không tạo policy mới."""
    parent, child_id = family
    assert _set(parent, child_id, "sai-mat-khau-roi", SECRET).status_code == 403
    assert parent.get(f"/parent/children/{child_id}/policy").json()["version"] == 1


def test_secret_must_differ_from_login_and_be_long_enough(family: tuple[TestClient, int]) -> None:
    """F5-1, D-025: mật khẩu mở khóa khác mật khẩu đăng nhập, tối thiểu 10 ký tự."""
    parent, child_id = family
    assert _set(parent, child_id, PARENT_PASSWORD, PARENT_PASSWORD).status_code == 422
    assert _set(parent, child_id, PARENT_PASSWORD, "ngan").status_code == 422


def test_other_parent_cannot_set_secret(
    family: tuple[TestClient, int], make_parent: Callable[[str], Parent], client: TestClient
) -> None:
    """F5-6 IDOR: phụ huynh khác không đặt được mật khẩu mở khóa cho trẻ không phải con mình."""
    _, child_id = family
    make_parent("nha.khac@lab.example")
    client.cookies.clear()
    client.headers["X-CSRF-Token"] = login(client, "nha.khac@lab.example")
    assert _set(client, child_id, PARENT_PASSWORD, SECRET).status_code == 404
