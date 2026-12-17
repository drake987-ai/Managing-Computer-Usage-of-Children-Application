"""F3-4: 90-day retention job and "Xóa toàn bộ dữ liệu của con tôi" (server + agent)."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.api.agent_v1 import enroll_limiter
from app.core.device_tokens import ACCESS_TTL
from app.db.base import utcnow
from app.db.models import (
    AuditLog,
    ChildRequest,
    Command,
    EnrollCode,
    Event,
    Parent,
    TokenRevocation,
    WebSession,
)
from app.services import retention
from tests.integration.conftest import PARENT_PASSWORD, login

EMAIL_A = "xoa.a@lab.example"
EMAIL_B = "xoa.b@lab.example"
Agent = tuple[TestClient, dict[str, Any], int]


@pytest.fixture
def agent(make_parent: Callable[[str], Parent], client: TestClient) -> Agent:
    enroll_limiter.reset()
    make_parent(EMAIL_A)
    make_parent(EMAIL_B)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_id = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()[
        "id"
    ]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    tokens = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "9a" * 32, "agent_version": "0.1.0"}
    ).json()
    return client, tokens, child_id


def _event(device_id: str, child_id: int, age: timedelta) -> Event:
    return Event(
        ts=utcnow() - age,
        device_id=device_id,
        child_id=child_id,
        type="app_start",
        subject="notepad.exe",
        duration_sec=0,
        idempotency_key=str(uuid.uuid4()),
    )


def _request(device_id: str, child_id: int, age: timedelta) -> ChildRequest:
    return ChildRequest(
        child_id=child_id,
        device_id=device_id,
        kind="more_time",
        reason_code="homework",
        created_at=utcnow() - age,
    )


def _count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def test_retention_deletes_only_rows_older_than_90_days(agent: Agent, db: Session) -> None:
    """F3-4: dữ liệu > 90 ngày bị xóa; dữ liệu mới giữ nguyên; bảng bảo mật hết hạn được dọn."""
    _, tokens, child_id = agent
    dev = tokens["device_id"]
    old, recent = timedelta(days=91), timedelta(days=89)
    db.add_all([_event(dev, child_id, old), _event(dev, child_id, recent)])
    db.add_all([_request(dev, child_id, old), _request(dev, child_id, recent)])
    db.add(Command(device_id=dev, type="unlock", created_at=utcnow() - old))
    db.add(AuditLog(actor_type="system", action="x.old", ts=utcnow() - old, child_id=child_id))
    db.add(
        EnrollCode(
            code_hash="0" * 64,
            parent_id=1,
            child_id=child_id,
            expires_at=utcnow() - old,
            created_at=utcnow() - old,
        )
    )
    db.add(TokenRevocation(jti="old-jti", device_id=dev, revoked_at=utcnow() - 2 * ACCESS_TTL))
    db.add(TokenRevocation(jti="live-jti", device_id=dev, revoked_at=utcnow()))
    db.add(
        WebSession(
            id_hash="e" * 64,
            role="child_view",
            child_id=child_id,
            csrf_token="t",
            expires_at=utcnow() - timedelta(hours=1),
        )
    )
    db.commit()
    audit_before = _count(db, AuditLog)

    counts = retention.apply_retention(db, 90)
    db.commit()

    assert counts["event"] == 1 and counts["child_request"] == 1 and counts["command"] == 1
    assert counts["audit_log"] == 1 and counts["enroll_code"] == 1
    assert counts["token_revocation"] == 1 and counts["web_session"] == 1
    assert _count(db, Event) == 1 and _count(db, ChildRequest) == 1
    assert _count(db, AuditLog) == audit_before - 1
    assert db.get(TokenRevocation, "live-jti") is not None
    # The parent's live dashboard session survives.
    assert _count(db, WebSession) == 1


def test_retention_loop_runs_at_start_and_stops_cleanly(agent: Agent, db: Session) -> None:
    """F3-4: tác vụ nền chạy ngay khi khởi động rồi lặp lại; hủy được khi tắt server."""
    _, tokens, child_id = agent
    db.add(_event(tokens["device_id"], child_id, timedelta(days=120)))
    db.commit()
    bind = db.get_bind()
    factory = sessionmaker(bind=bind, expire_on_commit=False)

    async def scenario() -> None:
        task = asyncio.create_task(retention.retention_loop(factory, 90, timedelta(hours=24)))
        for _ in range(100):
            await asyncio.sleep(0.02)
            with factory() as s:
                if (s.scalar(select(func.count()).select_from(Event)) or 0) == 0:
                    break
        await retention.stop(task)
        assert task.cancelled() or task.done()

    asyncio.run(scenario())
    db.expire_all()
    assert _count(db, Event) == 0


def test_purge_deletes_child_data_and_tells_agent(agent: Agent, db: Session) -> None:
    """F3-4: nút xóa → event/yêu cầu của trẻ mất ngay trên server, agent nhận lệnh purge_data;
    audit chỉ ghi số lượng, không chứa dữ liệu đã xóa."""
    client, tokens, child_id = agent
    dev = tokens["device_id"]
    db.add_all([_event(dev, child_id, timedelta(hours=1)) for _ in range(3)])
    db.add(_request(dev, child_id, timedelta(hours=1)))
    db.commit()

    with client.websocket_connect("/api/v1/ws") as ws:
        ws.send_json({"type": "auth", "access_token": tokens["access_token"]})
        assert ws.receive_json()["type"] == "auth_ok"
        r = client.post(f"/parent/children/{child_id}/purge", json={"password": PARENT_PASSWORD})
        assert r.status_code == 200, r.text
        cmd = ws.receive_json()
    assert r.json() == {
        "deleted_events": 3,
        "deleted_requests": 1,
        "command_ids": [cmd["id"]],
    }
    assert cmd["type"] == "purge_data" and cmd["args"] == {}
    db.expire_all()
    assert _count(db, Event) == 0 and _count(db, ChildRequest) == 0
    row = db.scalars(select(AuditLog).where(AuditLog.action == "child.purge")).one()
    assert json.loads(row.new_json or "{}") == {"events": 3, "requests": 1, "devices": 1}
    assert "notepad" not in (row.new_json or "")
    entry = client.get(f"/parent/audit?child_id={child_id}").json()["items"][0]
    assert entry["summary"] == "Xóa toàn bộ dữ liệu sử dụng máy của em."


def test_purge_requires_password_and_ownership(agent: Agent, db: Session) -> None:
    """F3-4/F5-1/F5-6: sai mật khẩu → 403 (tính vào khóa đăng nhập); thiếu CSRF → 403;
    trẻ nhà khác → 404; dữ liệu không bị xóa."""
    client, tokens, child_id = agent
    db.add(_event(tokens["device_id"], child_id, timedelta(hours=1)))
    db.commit()
    url = f"/parent/children/{child_id}/purge"
    assert client.post(url, json={"password": "sai-mat-khau-1"}).status_code == 403
    parent = db.scalars(select(Parent).where(Parent.email == EMAIL_A)).one()
    db.refresh(parent)
    assert parent.failed_logins == 1
    csrf = client.headers.pop("X-CSRF-Token")
    assert client.post(url, json={"password": PARENT_PASSWORD}).status_code == 403
    client.headers["X-CSRF-Token"] = csrf
    assert client.post(url, json={"password": PARENT_PASSWORD, "x": 1}).status_code == 422
    client.cookies.clear()
    client.headers["X-CSRF-Token"] = login(client, EMAIL_B)
    assert client.post(url, json={"password": PARENT_PASSWORD}).status_code == 404
    db.expire_all()
    assert _count(db, Event) == 1
    assert _count(db, Command) == 0
