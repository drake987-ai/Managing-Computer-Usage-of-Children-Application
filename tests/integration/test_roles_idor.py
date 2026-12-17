"""F5-6: roles parent / child-view / admin and IDOR between two parents, through HTTP."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi import APIRouter, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.deps import AdminPrincipal, ChildViewPrincipal, DbSession, ParentPrincipal
from app.core.websession import SESSION_COOKIE, create_web_session
from app.db import scoping
from app.db.base import utcnow
from app.db.models import Child, Device, Event, Parent
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
EMAIL_B = "nha.b@lab.example"
ADMIN = "quan.tri@lab.example"


def _router() -> APIRouter:
    """Minimal scoped routes, shaped like the real ones that P1-T4 adds."""
    router = APIRouter()

    @router.get("/parent/t/children/{child_id}")
    def read_child(child_id: int, p: ParentPrincipal, db: DbSession) -> dict[str, object]:
        assert p.parent_id is not None
        child = scoping.child_owned_by(db, p.parent_id, child_id)
        if child is None:
            raise HTTPException(404, "Không tìm thấy.")
        return {"id": child.id, "age_band": child.age_band}

    @router.patch("/parent/t/devices/{device_id}")
    def rename_device(device_id: str, p: ParentPrincipal, db: DbSession) -> dict[str, str]:
        assert p.parent_id is not None
        device = scoping.device_owned_by(db, p.parent_id, device_id)
        if device is None:
            raise HTTPException(404, "Không tìm thấy.")
        device.label = "đã đổi"
        db.commit()
        return {"label": device.label}

    @router.get("/parent/t/events")
    def list_events(p: ParentPrincipal, db: DbSession, child_id: int | None = None) -> list[int]:
        assert p.parent_id is not None
        return [e.id for e in db.scalars(scoping.events_of(p.parent_id, child_id))]

    @router.get("/child/t/me")
    def child_me(p: ChildViewPrincipal) -> dict[str, object]:
        return {"child_id": p.child_id}

    @router.get("/admin/t/ping")
    def admin_ping(p: AdminPrincipal) -> dict[str, bool]:
        return {"admin": p.is_admin}

    return router


@pytest.fixture
def families(
    db: Session, make_parent: Callable[[str], Parent]
) -> dict[str, tuple[Parent, Child, Device]]:
    out = {}
    for email in (EMAIL_A, EMAIL_B, ADMIN):
        parent = make_parent(email)
        child = Child(parent_id=parent.id, nickname_enc=b"x", age_band="6-11")
        db.add(child)
        db.flush()
        device = Device(child_id=child.id, label="PC", fingerprint_hash="f" * 64)
        db.add(device)
        db.commit()
        out[email] = (parent, child, device)
    return out


@pytest.fixture
def app_client(client: TestClient) -> TestClient:
    client.app.include_router(_router())  # type: ignore[attr-defined]
    client.app.state.settings.admin_emails = ADMIN  # type: ignore[attr-defined]
    return client


def test_parent_cannot_read_other_familys_child(
    app_client: TestClient, families: dict[str, tuple[Parent, Child, Device]]
) -> None:
    """F5-6: parent A đọc child của B → 404 (không lộ là id tồn tại)."""
    login(app_client, EMAIL_A)
    own, other = families[EMAIL_A][1], families[EMAIL_B][1]
    assert app_client.get(f"/parent/t/children/{own.id}").status_code == 200
    assert app_client.get(f"/parent/t/children/{other.id}").status_code == 404


def test_parent_cannot_modify_other_familys_device(
    app_client: TestClient, db: Session, families: dict[str, tuple[Parent, Child, Device]]
) -> None:
    """F5-6: parent A sửa device của B → 404 và dữ liệu B không đổi."""
    token = login(app_client, EMAIL_A)
    other = families[EMAIL_B][2]
    r = app_client.patch(f"/parent/t/devices/{other.id}", headers={"X-CSRF-Token": token})
    assert r.status_code == 404
    db.refresh(other)
    assert other.label == "PC"


def test_parent_cannot_list_other_familys_events(
    app_client: TestClient, db: Session, families: dict[str, tuple[Parent, Child, Device]]
) -> None:
    """F5-6: lọc event theo child_id của B → danh sách rỗng."""
    _, child_b, dev_b = families[EMAIL_B]
    db.add(
        Event(
            ts=utcnow(),
            device_id=dev_b.id,
            child_id=child_b.id,
            type="app_start",
            subject="notepad.exe",
            idempotency_key="k1",
        )
    )
    db.commit()
    login(app_client, EMAIL_A)
    assert app_client.get("/parent/t/events").json() == []
    assert app_client.get(f"/parent/t/events?child_id={child_b.id}").json() == []


def test_child_view_session_limited_to_child_routes(
    app_client: TestClient, db: Session, families: dict[str, tuple[Parent, Child, Device]]
) -> None:
    """F5-6: phiên child-view không vào được route của parent/admin."""
    child = families[EMAIL_A][1]
    raw, _ = create_web_session(db, "child_view", child_id=child.id)
    db.commit()
    app_client.cookies.set(SESSION_COOKIE, raw)
    assert app_client.get("/child/t/me").json() == {"child_id": child.id}
    assert app_client.get(f"/parent/t/children/{child.id}").status_code == 403
    assert app_client.get("/admin/t/ping").status_code == 403


def test_parent_cannot_use_child_view_routes(
    app_client: TestClient, families: dict[str, tuple[Parent, Child, Device]]
) -> None:
    """F5-6: vai trò tách biệt — parent không dùng route child-view."""
    login(app_client, EMAIL_A)
    assert app_client.get("/child/t/me").status_code == 403


def test_admin_role(
    app_client: TestClient, families: dict[str, tuple[Parent, Child, Device]]
) -> None:
    """F5-6/D-013: chỉ admin vào route admin; admin vẫn không đọc được trẻ nhà khác."""
    login(app_client, EMAIL_A)
    assert app_client.get("/admin/t/ping").status_code == 403
    app_client.cookies.clear()

    login(app_client, ADMIN)
    assert app_client.get("/admin/t/ping").json() == {"admin": True}
    other = families[EMAIL_A][1]
    assert app_client.get(f"/parent/t/children/{other.id}").status_code == 404


def test_no_session_is_401(app_client: TestClient) -> None:
    """F5-6: chưa đăng nhập → 401."""
    assert app_client.get("/parent/t/events").status_code == 401
    assert app_client.get("/child/t/me").status_code == 401
