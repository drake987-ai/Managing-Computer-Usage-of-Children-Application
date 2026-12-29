"""P-3/F4-2: urgent commands over WebSocket, heartbeat fallback, acks, parent command API."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from app.api.agent_v1 import enroll_limiter
from app.core.signing import verify_document
from app.db.models import AuditLog, Command, Parent
from app.services.policy import DEFAULT_POLICY_PATH
from tests.integration.conftest import login

EMAIL_A = "lenh.a@lab.example"
EMAIL_B = "lenh.b@lab.example"
Agent = tuple[TestClient, dict[str, Any], int]


def _enroll(client: TestClient, child_id: int, fp: str = "ab") -> dict[str, Any]:
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    r = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": fp * 32, "agent_version": "0.1.0"}
    )
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def agent(make_parent: Callable[[str], Parent], client: TestClient) -> Agent:
    enroll_limiter.reset()
    make_parent(EMAIL_A)
    make_parent(EMAIL_B)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_id = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()[
        "id"
    ]
    return client, _enroll(client, child_id), child_id


def _bearer(tokens: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _beat(client: TestClient, tokens: dict[str, Any], **extra: Any) -> dict[str, Any]:
    body = {
        "policy_version": 1,
        "state": "active",
        "quota_used_sec": {"daily": 0, "groups": {}},
        "client_wall_time": time.time(),
        "mono_elapsed": 10.0,
        "clock_tamper": {"detected": False, "delta_sec": 0},
        **extra,
    }
    r = client.post("/api/v1/heartbeat", json=body, headers=_bearer(tokens))
    assert r.status_code == 200, r.text
    return r.json()


def _auth(ws: Any, tokens: dict[str, Any]) -> None:
    ws.send_json({"type": "auth", "access_token": tokens["access_token"]})
    hello = ws.receive_json()
    assert hello["type"] == "auth_ok" and abs(hello["server_time"] - time.time()) < 5


def test_lock_now_reaches_open_socket_under_one_second(agent: Agent, db: Session) -> None:
    """P-3/F4-2: PH bấm "khóa ngay" → agent nhận qua WS < 1 s, kèm ai đặt + lý do (NT4)."""
    client, tokens, child_id = agent
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        start = time.monotonic()
        r = client.post(
            f"/parent/children/{child_id}/commands",
            json={"type": "lock_now", "reason": "Đến giờ ăn tối"},
        )
        assert r.status_code == 201, r.text
        cmd = ws.receive_json()
        assert time.monotonic() - start < 1.0
        assert cmd["id"] == r.json()["command_ids"][0]
        assert cmd["type"] == "lock_now"
        assert cmd["args"] == {"set_by": "PH", "reason": "Đến giờ ăn tối"}

        ws.send_json({"type": "ack", "id": cmd["id"]})
        assert ws.receive_json() == {"type": "ack_ok", "id": cmd["id"]}
        ws.send_json({"type": "ping"})
        assert ws.receive_json()["type"] == "pong"

    db.expire_all()
    row = db.get(Command, cmd["id"])
    assert row is not None and row.delivered_at is not None and row.acked_at is not None
    assert _beat(client, tokens)["commands"] == []  # acked → no longer re-sent


def test_offline_commands_come_via_heartbeat_and_on_reconnect(agent: Agent) -> None:
    """P-3: không có WS → lệnh vẫn tới qua heartbeat; nối WS lại → gửi mọi lệnh chưa ack."""
    client, tokens, child_id = agent
    r = client.post(
        f"/parent/children/{child_id}/commands", json={"type": "add_minutes", "minutes": 15}
    )
    cmd_id = r.json()["command_ids"][0]
    beat = _beat(client, tokens)
    assert beat["commands"] == [
        {"id": cmd_id, "type": "add_minutes", "args": {"minutes": 15, "set_by": "PH"}}
    ]
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        assert ws.receive_json()["id"] == cmd_id  # unacked → sent again (idempotent by id)
    assert client.post(f"/api/v1/commands/{cmd_id}/ack", headers=_bearer(tokens)).status_code == 204
    assert _beat(client, tokens)["commands"] == []


def test_device_cannot_ack_another_devices_command(agent: Agent) -> None:
    """F5-6: thiết bị chỉ ack được lệnh của chính nó (lệnh khác → 404, không bị ack)."""
    client, tokens, child_id = agent
    other = _enroll(client, child_id, fp="cd")
    ids = client.post(f"/parent/children/{child_id}/commands", json={"type": "unlock"}).json()[
        "command_ids"
    ]
    assert len(ids) == 2  # one per active device
    mine = {c["id"] for c in _beat(client, tokens)["commands"]}
    theirs = next(i for i in ids if i not in mine)
    r = client.post(f"/api/v1/commands/{theirs}/ack", headers=_bearer(tokens))
    assert r.status_code == 404 and r.json()["error"] == "not_found"
    assert [c["id"] for c in _beat(client, other)["commands"]] == [theirs]


@pytest.mark.parametrize(
    "first",
    [
        {"type": "auth", "access_token": "khong-hop-le"},
        {"type": "ping"},
        "not json",
    ],
)
def test_socket_requires_valid_auth_first(agent: Agent, first: Any) -> None:
    """P-3: khung đầu phải là auth với access token hợp lệ, nếu không → đóng 4401."""
    client, _, _ = agent
    with client.websocket_connect("/api/v1/ws") as ws:
        if isinstance(first, str):
            ws.send_text(first)
        else:
            ws.send_json(first)
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401


def test_unknown_frame_after_auth_closes_4400(agent: Agent) -> None:
    """P-3: khung lạ sau khi xác thực → đóng 4400."""
    client, tokens, _ = agent
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        ws.send_json({"type": "run_shell", "cmd": "x"})
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4400


def test_removing_device_closes_its_socket(agent: Agent) -> None:
    """F5-4: PH gỡ thiết bị → WS của nó bị đóng 4401 ngay; nối lại bị từ chối."""
    client, tokens, _ = agent
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        assert client.delete(f"/parent/devices/{tokens['device_id']}").status_code == 204
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401
    with client.websocket_connect("/api/v1/ws") as ws:
        ws.send_json({"type": "auth", "access_token": tokens["access_token"]})
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401


@pytest.mark.parametrize(
    "body",
    [
        {"type": "add_minutes"},
        {"type": "add_minutes", "minutes": 20},
        {"type": "unlock", "minutes": 15},
        {"type": "unlock", "reason": "x"},
        {"type": "purge_data"},
        {"type": "lock_now", "reason": "x" * 81},
        {"type": "lock_now", "extra": 1},
    ],
)
def test_command_body_is_strict(agent: Agent, body: dict[str, Any]) -> None:
    """P-3/D-016: chỉ 3 lệnh khẩn; số phút 15/30/60; trường lạ → 422."""
    client, _, child_id = agent
    assert client.post(f"/parent/children/{child_id}/commands", json=body).status_code == 422


def test_command_scoping_and_no_device(agent: Agent) -> None:
    """F5-6: trẻ nhà khác → 404; trẻ chưa có máy → 409."""
    client, _, child_id = agent
    bare = client.post("/parent/children", json={"nickname": "Na", "age_band": "6-11"}).json()["id"]
    assert (
        client.post(f"/parent/children/{bare}/commands", json={"type": "unlock"}).status_code == 409
    )
    client.cookies.clear()
    client.headers["X-CSRF-Token"] = login(client, EMAIL_B)
    r = client.post(f"/parent/children/{child_id}/commands", json={"type": "lock_now"})
    assert r.status_code == 404


def test_command_is_audited_and_child_sees_it(agent: Agent, db: Session) -> None:
    """F4-4/NT5: lệnh khẩn ghi audit (không có tên PH trong old/new), trẻ đọc được."""
    client, _, child_id = agent
    client.post(
        f"/parent/children/{child_id}/commands", json={"type": "lock_now", "reason": "Đi ngủ"}
    )
    row = db.scalars(select(AuditLog).where(AuditLog.action == "command.lock_now")).one()
    assert json.loads(row.new_json or "{}") == {"reason": "Đi ngủ", "devices": 1}
    entry = client.get(f"/parent/audit?child_id={child_id}").json()["items"][0]
    assert entry["summary"] == "Khóa máy ngay." and entry["details"] == ["Lý do: Đi ngủ"]


def test_policy_change_pushes_policy_updated(agent: Agent) -> None:
    """F4-2: đổi luật → lệnh policy_updated tới máy ngay (không chờ heartbeat 60 s)."""
    client, tokens, child_id = agent
    body = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    body["quota"] = {"weekday_min": 45, "weekend_min": 90}
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        assert client.post(f"/parent/children/{child_id}/policy", json=body).status_code == 201
        cmd = ws.receive_json()
    assert cmd["type"] == "policy_updated" and cmd["args"] == {"version": 2}


def test_p1_exit_flow(agent: Agent) -> None:
    """P-1, P-2, P-3, P-4, F4-3 — Tiêu chí thoát P1: enroll → heartbeat → policy (chữ ký hợp lệ)
    → events (gửi lại = 0
    trùng) → WS nhận lệnh < 1 s."""
    client, tokens, child_id = agent
    assert _beat(client, tokens)["latest_policy_version"] == 1
    doc = client.get("/api/v1/policy", headers=_bearer(tokens)).json()
    assert verify_document(tokens["policy_verify_key"], doc)
    batch = {
        "events": [
            {
                "idempotency_key": str(uuid.uuid4()),
                "ts": time.time() - 30,
                "type": "app_start",
                "subject": "notepad.exe",
                "duration_sec": 0,
                "policy_id": doc["policy_id"],
            }
        ]
    }
    first = client.post("/api/v1/events", json=batch, headers=_bearer(tokens)).json()
    again = client.post("/api/v1/events", json=batch, headers=_bearer(tokens)).json()
    assert (first["accepted"], again["accepted"], again["duplicates"]) == (1, 0, 1)
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        start = time.monotonic()
        client.post(
            f"/parent/children/{child_id}/commands", json={"type": "add_minutes", "minutes": 30}
        )
        assert ws.receive_json()["type"] == "add_minutes"
        assert time.monotonic() - start < 1.0


def test_socket_closes_when_access_token_expires(
    agent: Agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P-3/F5-4: token hết hạn khi WS đang mở → đóng 4401 để agent refresh rồi nối lại."""
    from app.api import agent_v1

    client, tokens, _ = agent
    real = agent_v1._ws_authenticate

    def short_lived(app: Any, token: str) -> tuple[str, float]:
        device_id, _ = real(app, token)
        return device_id, time.time() + 0.3

    monkeypatch.setattr(agent_v1, "_ws_authenticate", short_lived)
    with client.websocket_connect("/api/v1/ws") as ws:
        _auth(ws, tokens)
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401
