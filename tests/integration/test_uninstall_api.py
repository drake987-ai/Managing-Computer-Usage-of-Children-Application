"""F4-5/D-015: gỡ cài đặt hợp pháp — server kiểm mật khẩu phụ huynh, khóa 15' sau 5 lần sai,
ghi audit (PH và trẻ đều xem được), không lưu mật khẩu."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter, uninstall_limiter
from app.db.models import AuditLog, Parent
from tests.integration.conftest import PARENT_PASSWORD, login

EMAIL = "nha.go@lab.example"


@pytest.fixture
def agent(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, str]:
    enroll_limiter.reset()
    uninstall_limiter.reset()
    make_parent(EMAIL)
    client.headers["X-CSRF-Token"] = login(client, EMAIL)
    child_id = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()[
        "id"
    ]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    tokens = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "ab" * 32, "agent_version": "0.1.0"}
    ).json()
    return client, tokens["access_token"]


def _uninstall(client: TestClient, token: str, password: str) -> Any:
    return client.post(
        "/api/v1/uninstall",
        json={"password": password},
        headers={"Authorization": f"Bearer {token}"},
    )


def _actions(db: Session) -> list[str]:
    db.expire_all()
    rows = db.scalars(select(AuditLog).where(AuditLog.action.like("device.uninstall%")))
    return [r.action for r in rows]


def test_correct_password_is_accepted_and_audited(
    agent: tuple[TestClient, str], db: Session
) -> None:
    """F4-5: đúng mật khẩu PH → 200, audit `device.uninstall` (không chứa mật khẩu)."""
    client, token = agent
    r = _uninstall(client, token, PARENT_PASSWORD)
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert _actions(db) == ["device.uninstall"]
    rows = db.scalars(select(AuditLog).where(AuditLog.action == "device.uninstall")).all()
    assert all(PARENT_PASSWORD not in (r.new_json or "") for r in rows)


def test_five_wrong_passwords_lock_for_15_minutes(
    agent: tuple[TestClient, str], db: Session
) -> None:
    """F4-5/F5-1: 5 lần sai → 423 kể cả khi nhập đúng sau đó; mỗi lần sai đều ghi audit."""
    client, token = agent
    for _ in range(5):
        assert _uninstall(client, token, "sai-mat-khau").status_code == 403
    r = _uninstall(client, token, PARENT_PASSWORD)
    assert r.status_code == 423 and r.json() == {"error": "locked"}
    assert _actions(db) == ["device.uninstall_failed"] * 5


def test_requires_device_token_and_no_extra_fields(agent: tuple[TestClient, str]) -> None:
    """F5-4: không có token thiết bị → 401; trường lạ → 422."""
    client, token = agent
    assert client.post("/api/v1/uninstall", json={"password": "x"}).status_code == 401
    r = client.post(
        "/api/v1/uninstall",
        json={"password": "x", "note": "y"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 422
