"""P-2/M6/F1-5/D-005: heartbeat — server time, policy version, commands, clock tampering."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter
from app.db.models import AuditLog, Command, Device, Event, Parent
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
THREE_HOURS = 3 * 3600


@pytest.fixture
def agent(
    make_parent: Callable[[str], Parent], client: TestClient
) -> tuple[TestClient, dict[str, Any], int]:
    enroll_limiter.reset()
    make_parent(EMAIL_A)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_id = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()[
        "id"
    ]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    tokens = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "ef" * 32, "agent_version": "0.1.0"}
    ).json()
    return client, tokens, child_id


def _beat(client: TestClient, tokens: dict[str, Any], **overrides: Any) -> Any:
    body: dict[str, Any] = {
        "policy_version": 1,
        "state": "active",
        "quota_used_sec": {"daily": 1830, "groups": {"games": 600}},
        "client_wall_time": time.time(),
        "mono_elapsed": 86400.2,
        "clock_tamper": {"detected": False, "delta_sec": 0},
    }
    body.update(overrides)
    return client.post(
        "/api/v1/heartbeat",
        json=body,
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )


def _tamper_rows(db: Session) -> list[dict[str, Any]]:
    db.expire_all()
    rows = db.scalars(
        select(AuditLog).where(AuditLog.action == "device.clock_tamper").order_by(AuditLog.id)
    )
    return [json.loads(r.new_json or "{}") for r in rows]


def test_heartbeat_returns_server_time_and_policy_version(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """P-2/M6: trả giờ server + version policy mới nhất; cập nhật last_seen/last_policy."""
    client, tokens, child_id = agent
    r = _beat(client, tokens, policy_version=0)
    assert r.status_code == 200, r.text
    body = r.json()
    assert abs(body["server_time"] - time.time()) < 5
    assert body["latest_policy_version"] == 1  # default policy → agent must GET /policy
    assert body["commands"] == []

    device = db.get(Device, tokens["device_id"])
    assert device is not None and device.last_policy_version == 0
    assert device.last_seen_at is not None
    assert _tamper_rows(db) == []

    # A new policy version shows up on the next beat.
    client.post(
        f"/parent/children/{child_id}/policy",
        json=client.get(f"/parent/children/{child_id}/policy").json()["body"],
    )
    assert _beat(client, tokens).json()["latest_policy_version"] == 2


def test_clock_set_back_3h_is_audited_not_an_event(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """F1-5/D-005: lùi đồng hồ 3 giờ → ghi audit device.clock_tamper (từ agent và từ đối
    chiếu giờ server), không tạo event mới (giữ lược đồ F3-1)."""
    client, tokens, child_id = agent
    r = _beat(
        client,
        tokens,
        client_wall_time=time.time() - THREE_HOURS,
        clock_tamper={"detected": True, "delta_sec": -THREE_HOURS},
    )
    assert r.status_code == 200, r.text
    rows = _tamper_rows(db)
    assert {(row["source"], round(row["delta_sec"] / 60)) for row in rows} == {
        ("agent", -180),
        ("server", -180),
    }
    audit = db.scalars(select(AuditLog).where(AuditLog.action == "device.clock_tamper")).first()
    assert audit is not None and audit.child_id == child_id  # visible to parent and child (NT5)
    assert audit.actor_type == "device" and audit.target_id == tokens["device_id"]
    assert db.scalar(select(Event)) is None


def test_clock_tamper_is_not_logged_every_minute(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """M6: đồng hồ vẫn lệch ở các heartbeat sau → không ghi lặp; lệch thêm → ghi mới."""
    client, tokens, _ = agent
    for _ in range(3):
        _beat(client, tokens, client_wall_time=time.time() - THREE_HOURS)
    assert len(_tamper_rows(db)) == 1
    _beat(client, tokens, client_wall_time=time.time() - 2 * THREE_HOURS)
    assert [round(r["delta_sec"] / 3600) for r in _tamper_rows(db)] == [-3, -6]


def test_small_drift_is_not_tampering(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """M6: lệch dưới ngưỡng 5 phút (NTP trôi) không bị coi là chỉnh đồng hồ."""
    client, tokens, _ = agent
    _beat(client, tokens, client_wall_time=time.time() + 90)
    assert _tamper_rows(db) == []


def test_commands_redelivered_until_acked(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """P-3/F4-2: lệnh chờ được gửi qua heartbeat (dự phòng WS) tới khi agent ack."""
    client, tokens, _ = agent
    dev = tokens["device_id"]
    cmd = Command(device_id=dev, type="add_minutes", args_json='{"minutes": 15}')
    db.add(cmd)
    db.commit()

    first = _beat(client, tokens).json()["commands"]
    assert first == [{"id": cmd.id, "type": "add_minutes", "args": {"minutes": 15}}]
    assert _beat(client, tokens).json()["commands"] == first  # not acked yet → again
    db.expire_all()
    delivered = db.get(Command, cmd.id)
    assert delivered is not None and delivered.delivered_at is not None

    assert _beat(client, tokens, acked_command_ids=[cmd.id]).json()["commands"] == []
    db.expire_all()
    acked = db.get(Command, cmd.id)
    assert acked is not None and acked.acked_at is not None


def test_device_cannot_ack_or_see_other_devices_commands(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """F5-6: device_id lấy từ token — không nhận/ack lệnh của thiết bị khác."""
    client, tokens, child_id = agent
    other = Device(child_id=child_id, label="Máy khác", fingerprint_hash="0" * 64)
    db.add(other)
    db.flush()
    cmd = Command(device_id=other.id, type="lock_now")
    db.add(cmd)
    db.commit()
    assert _beat(client, tokens, acked_command_ids=[cmd.id]).json()["commands"] == []
    db.expire_all()
    still = db.get(Command, cmd.id)
    assert still is not None and still.acked_at is None and still.delivered_at is None


def test_heartbeat_requires_valid_token_and_rejects_extra_fields(
    agent: tuple[TestClient, dict[str, Any], int],
) -> None:
    """F5-4/NT2: cần access token; không nhận trường lạ (vd tiêu đề cửa sổ)."""
    client, tokens, _ = agent
    assert _beat(client, {"access_token": "v1.bad.token"}).status_code == 401
    assert _beat(client, tokens, window_title="x").status_code == 422
    assert _beat(client, tokens, state="hidden").status_code == 422
    assert client.delete(f"/parent/devices/{tokens['device_id']}").status_code == 204
    r = _beat(client, tokens)
    assert r.status_code == 401 and r.json()["error"] == "device_revoked"


def test_no_tray_state_is_audited_once_per_window(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """F5-9: agent tự dừng vì mất icon khay → heartbeat state `no_tray` → audit
    `device.tray_missing` (PH và trẻ đều thấy, NT5), tối đa 1 lần/30 phút; không tạo event."""
    client, tokens, child_id = agent
    assert _beat(client, tokens, state="no_tray").status_code == 200
    assert _beat(client, tokens, state="no_tray").status_code == 200
    assert _beat(client, tokens, state="hidden").status_code == 422
    db.expire_all()
    rows = db.scalars(select(AuditLog).where(AuditLog.action == "device.tray_missing")).all()
    assert len(rows) == 1 and rows[0].child_id == child_id
    assert db.scalars(select(Event)).first() is None
    view = client.get(f"/parent/audit?child_id={child_id}").json()
    assert any("Biểu tượng" in str(item) for item in view["items"])
