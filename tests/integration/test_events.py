"""F3-1/P-4/NT2: batched event upload with idempotency and subject validation."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter
from app.db.models import Child, Device, Event, Parent, Policy
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
F3_1_FIELDS = {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}


@pytest.fixture
def agent(
    make_parent: Callable[[str], Parent], client: TestClient
) -> tuple[TestClient, dict[str, Any], int]:
    enroll_limiter.reset()
    make_parent(EMAIL_A)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    r = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"})
    child_id = r.json()["id"]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    tokens = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "12" * 32, "agent_version": "0.1.0"}
    ).json()
    return client, tokens, child_id


def _ev(type_: str = "blocked_domain", subject: str = "example-blocked.test", **kw: Any) -> dict:
    return {
        "idempotency_key": str(uuid.uuid4()),
        "ts": time.time() - 60,
        "type": type_,
        "subject": subject,
        "duration_sec": 0,
        "policy_id": None,
        **kw,
    }


def _post(client: TestClient, tokens: dict[str, Any], events: list[dict]) -> Any:
    return client.post(
        "/api/v1/events",
        json={"events": events},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )


def test_event_table_has_only_f3_1_fields() -> None:
    """F3-1: bảng event chỉ có đúng các trường đặc tả + khóa idempotency kỹ thuật."""
    columns = {c.key for c in inspect(Event).columns}
    assert columns == F3_1_FIELDS | {"id", "idempotency_key"}


def test_batch_is_stored_with_ids_from_token(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """F3-1: device_id/child_id lấy từ token; subject tên miền rút gọn về cấp hai."""
    client, tokens, child_id = agent
    policy_id = db.scalar(select(Policy.id).where(Policy.child_id == child_id))
    events = [
        _ev("app_start", "Minecraft.exe", duration_sec=0),
        _ev("app_stop", "minecraft.exe", duration_sec=1200, policy_id=policy_id),
        _ev("domain_query", "www.hoc.truong.edu.vn"),
        _ev("quota_warning", "daily"),
    ]
    r = _post(client, tokens, events)
    assert r.status_code == 200, r.text
    assert r.json() == {"accepted": 4, "duplicates": 0, "expired": 0}
    rows = list(db.scalars(select(Event).order_by(Event.id)))
    assert [e.subject for e in rows] == [
        "minecraft.exe",
        "minecraft.exe",
        "truong.edu.vn",
        "daily",
    ]
    assert {(e.device_id, e.child_id) for e in rows} == {(tokens["device_id"], child_id)}
    assert rows[1].duration_sec == 1200 and rows[1].policy_id == policy_id


def test_resending_old_batch_creates_no_duplicates(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """P-4: gửi lại lô cũ (sau mất mạng) → 0 bản ghi trùng; trùng trong cùng lô cũng bị bỏ."""
    client, tokens, _ = agent
    batch = [_ev(), _ev("blocked_app", "game.exe")]
    assert _post(client, tokens, batch).json() == {"accepted": 2, "duplicates": 0, "expired": 0}
    again = _post(client, tokens, [*batch, _ev("locked", "schedule")])
    assert again.json() == {"accepted": 1, "duplicates": 2, "expired": 0}
    same_key = _ev()
    inner = _post(client, tokens, [same_key, same_key])
    assert inner.json() == {"accepted": 1, "duplicates": 1, "expired": 0}
    assert db.scalar(select(func.count()).select_from(Event)) == 4


@pytest.mark.parametrize(
    ("type_", "subject"),
    [
        ("blocked_domain", "https://example-blocked.test/page?q=1"),
        ("domain_query", "example.test/search"),
        ("domain_query", "example.test:443"),
        ("app_start", "C:\\Games\\game.exe"),
        ("app_start", "Bài tập toán - Word"),  # window title, not an app file name
        ("quota_warning", "con đang làm bài"),
        ("locked", "user@example.test"),
    ],
)
def test_url_or_free_text_subject_rejects_batch(
    agent: tuple[TestClient, dict[str, Any], int], db: Session, type_: str, subject: str
) -> None:
    """NT2/F3-1: subject là URL, đường dẫn, tiêu đề cửa sổ hay câu chữ → 422 cả lô."""
    client, tokens, _ = agent
    r = _post(client, tokens, [_ev(), _ev(type_, subject)])
    assert r.status_code == 422
    assert db.scalar(select(func.count()).select_from(Event)) == 0


def test_unknown_type_extra_field_and_client_ids_rejected(
    agent: tuple[TestClient, dict[str, Any], int],
) -> None:
    """F3-1: type ngoài enum, trường lạ, hay client tự gửi device_id/child_id → 422."""
    client, tokens, child_id = agent
    assert _post(client, tokens, [_ev("keystroke", "a")]).status_code == 422
    assert _post(client, tokens, [_ev(window_title="x")]).status_code == 422
    assert _post(client, tokens, [_ev(child_id=child_id)]).status_code == 422
    assert _post(client, tokens, [_ev(idempotency_key="1")]).status_code == 422
    assert _post(client, tokens, [_ev(ts=time.time() + 3 * 86400)]).status_code == 422


def test_batch_size_limit_and_auth(agent: tuple[TestClient, dict[str, Any], int]) -> None:
    """P-4: lô tối đa 500; cần access token hợp lệ."""
    client, tokens, _ = agent
    assert _post(client, tokens, [_ev() for _ in range(501)]).status_code == 422
    assert _post(client, tokens, []).status_code == 422
    assert _post(client, {"access_token": "nope"}, [_ev()]).status_code == 401
    assert _post(client, tokens, [_ev() for _ in range(500)]).json()["accepted"] == 500


def test_expired_events_and_foreign_policy_ids(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """F3-4/F5-6: event quá hạn lưu trữ bị bỏ; policy_id của trẻ khác không được gắn."""
    client, tokens, child_id = agent
    other_parent = db.scalars(select(Parent)).one()
    other = Child(parent_id=other_parent.id, nickname_enc=b"x", age_band="6-11")
    db.add(other)
    db.flush()
    foreign = Policy(child_id=other.id, version=1, body_json="{}", signature="x")
    db.add(foreign)
    db.commit()
    old = _ev(ts=time.time() - 100 * 86400)
    r = _post(client, tokens, [old, _ev(policy_id=foreign.id)])
    assert r.json() == {"accepted": 1, "duplicates": 0, "expired": 1}
    stored = db.scalars(select(Event)).one()
    assert stored.policy_id is None


def test_revoked_device_cannot_upload(
    agent: tuple[TestClient, dict[str, Any], int], db: Session
) -> None:
    """F5-4: thiết bị đã gỡ không gửi được event."""
    client, tokens, _ = agent
    client.delete(f"/parent/devices/{tokens['device_id']}")
    r = _post(client, tokens, [_ev()])
    assert r.status_code == 401 and r.json()["error"] == "device_revoked"
    assert db.get(Device, tokens["device_id"]) is not None
