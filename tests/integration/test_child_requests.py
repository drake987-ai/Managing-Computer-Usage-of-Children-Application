"""NT3 + D-007/D-016: trẻ gửi yêu cầu (xin thêm giờ / chặn nhầm) qua agent; phụ huynh duyệt hoặc
từ chối, chọn số phút; lệnh `add_minutes` + `request_answered` xuống máy trẻ; mọi yêu cầu có phản
hồi; chống IDOR và CSRF."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter, request_limiter
from app.db.base import utcnow
from app.db.models import AuditLog, ChildRequest, Device, Parent
from app.services.requests import HOURLY_LIMIT, RequestError, create_request
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
EMAIL_B = "nha.b@lab.example"


@pytest.fixture
def agent(
    make_parent: Callable[[str], Parent], client: TestClient
) -> tuple[TestClient, dict[str, str], int]:
    enroll_limiter.reset()
    request_limiter.reset()
    make_parent(EMAIL_A)
    make_parent(EMAIL_B)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_id = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()[
        "id"
    ]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    tokens = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "cd" * 32, "agent_version": "0.1.0"}
    ).json()
    return client, {"Authorization": f"Bearer {tokens['access_token']}"}, child_id


def _ask(client: TestClient, auth: dict[str, str], **body: Any) -> Any:
    return client.post("/api/v1/requests", json=body, headers=auth)


def _commands(client: TestClient, auth: dict[str, str]) -> list[dict[str, Any]]:
    beat = {
        "policy_version": 1,
        "state": "active",
        "quota_used_sec": {"daily": 0, "groups": {}},
        "client_wall_time": time.time(),
        "mono_elapsed": 10.0,
    }
    return client.post("/api/v1/heartbeat", json=beat, headers=auth).json()["commands"]


def test_child_asks_for_more_time_without_minutes_or_free_text(
    agent: tuple[TestClient, dict[str, str], int],
) -> None:
    """NT3/D-007/D-016: chỉ kind + mã lý do; gửi lại khi còn chờ → cùng yêu cầu (không spam)."""
    client, auth, _child = agent
    r = _ask(client, auth, kind="more_time", reason_code="homework")
    assert r.status_code == 201 and r.json()["created"] is True
    again = _ask(client, auth, kind="more_time", reason_code="almost_done")
    assert again.json() == {"request_id": r.json()["request_id"], "created": False}
    for bad in (
        {"kind": "more_time", "reason_code": "homework", "minutes": 60},
        {"kind": "more_time", "reason_code": "homework", "note": "cho con chơi thêm"},
        {"kind": "more_time", "reason_code": "homework", "subject": "game.exe"},
        {"kind": "more_time", "reason_code": "vi_em_thich"},
        {"kind": "unlock_all", "reason_code": "other"},
    ):
        assert _ask(client, auth, **bad).status_code == 422, bad


def test_wrong_block_subject_is_app_or_second_level_domain(
    agent: tuple[TestClient, dict[str, str], int], db: Session
) -> None:
    """NT2: subject = tên .exe hoặc tên miền cấp hai — không bao giờ URL."""
    client, auth, _child = agent
    ok = _ask(
        client, auth, kind="wrong_block", subject="www.hoc.truong.edu.vn", reason_code="homework"
    )
    assert ok.status_code == 201
    assert (
        _ask(client, auth, kind="wrong_block", subject="Game.EXE", reason_code="other").status_code
        == 201
    )
    for subject in ("https://vi.wikipedia.org/wiki/Mèo", "vi.wikipedia.org/wiki", "a b", None):
        r = _ask(client, auth, kind="wrong_block", subject=subject, reason_code="wrong_block")
        assert r.status_code == 422, subject
    db.expire_all()
    subjects = sorted(r.subject for r in db.scalars(select(ChildRequest)))
    assert subjects == ["game.exe", "truong.edu.vn"]


def test_approve_more_time_sends_parent_minutes_and_answer(
    agent: tuple[TestClient, dict[str, str], int], db: Session
) -> None:
    """NT3/D-016/F4-2: PH chọn 30' → `add_minutes {30}` + `request_answered` có tên PH và lời
    nhắn; audit `request.answer`; trả lời lần hai → 409."""
    client, auth, child_id = agent
    rid = _ask(client, auth, kind="more_time", reason_code="homework").json()["request_id"]
    inbox = client.get(f"/parent/requests?child_id={child_id}&status=pending").json()
    assert [i["id"] for i in inbox["items"]] == [rid]
    assert (
        client.post(f"/parent/requests/{rid}/answer", json={"decision": "approve"}).status_code
        == 422
    )
    bad = client.post(f"/parent/requests/{rid}/answer", json={"decision": "approve", "minutes": 45})
    assert bad.status_code == 422
    r = client.post(
        f"/parent/requests/{rid}/answer",
        json={"decision": "approve", "minutes": 30, "response": "Làm bài xong thì nghỉ nhé"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["request"]["status"] == "approved"
    cmds = {c["type"]: c["args"] for c in _commands(client, auth)}
    assert cmds["add_minutes"] == {"minutes": 30, "set_by": "PH"}
    assert cmds["request_answered"] == {
        "request_id": rid,
        "status": "approved",
        "minutes": 30,
        "response": "Làm bài xong thì nghỉ nhé",
        "set_by": "PH",
    }
    again = client.post(f"/parent/requests/{rid}/answer", json={"decision": "deny"})
    assert again.status_code == 409
    audit = db.scalars(select(AuditLog).where(AuditLog.action == "request.answer")).all()
    assert len(audit) == 1 and audit[0].child_id == child_id


def test_deny_wrong_block_still_answers_the_child(
    agent: tuple[TestClient, dict[str, str], int],
) -> None:
    """NT3: từ chối cũng là một phản hồi; không cho chọn số phút với báo chặn nhầm."""
    client, auth, _child = agent
    rid = _ask(client, auth, kind="wrong_block", subject="vi.wikipedia.org", reason_code="homework")
    rid = rid.json()["request_id"]
    no_minutes = client.post(
        f"/parent/requests/{rid}/answer", json={"decision": "approve", "minutes": 15}
    )
    assert no_minutes.status_code == 422
    assert (
        client.post(f"/parent/requests/{rid}/answer", json={"decision": "deny"}).status_code == 200
    )
    cmds = _commands(client, auth)
    assert [c["type"] for c in cmds] == ["request_answered"]
    assert cmds[0]["args"]["status"] == "denied"


def test_other_parent_cannot_see_or_answer(agent: tuple[TestClient, dict[str, str], int]) -> None:
    """F5-6 IDOR: PH khác không thấy, không trả lời được (404 như không tồn tại)."""
    client, auth, _child = agent
    rid = _ask(client, auth, kind="more_time", reason_code="other").json()["request_id"]
    client.headers["X-CSRF-Token"] = login(client, EMAIL_B)
    assert client.get("/parent/requests").json()["total"] == 0
    r = client.post(f"/parent/requests/{rid}/answer", json={"decision": "approve", "minutes": 60})
    assert r.status_code == 404


def test_answer_needs_csrf(agent: tuple[TestClient, dict[str, str], int]) -> None:
    """F5-2: route ghi của PH bắt buộc CSRF."""
    client, auth, _child = agent
    rid = _ask(client, auth, kind="more_time", reason_code="other").json()["request_id"]
    token = client.headers.pop("X-CSRF-Token")
    assert (
        client.post(f"/parent/requests/{rid}/answer", json={"decision": "deny"}).status_code == 403
    )
    client.headers["X-CSRF-Token"] = token


def test_requests_need_a_device_token(client: TestClient) -> None:
    """D-004/P-1: chỉ agent đã ghép đôi mới gửi được yêu cầu."""
    assert (
        client.post(
            "/api/v1/requests", json={"kind": "more_time", "reason_code": "other"}
        ).status_code
        == 401
    )


def test_hourly_cap_per_device(agent: tuple[TestClient, dict[str, str], int], db: Session) -> None:
    """NT3 chống spam: tối đa 20 yêu cầu/giờ/máy."""
    device = db.scalars(select(Device)).one()
    now = utcnow()
    for i in range(HOURLY_LIMIT):
        create_request(
            db,
            device,
            kind="wrong_block",
            subject=f"site{i}.example",
            reason_code="other",
            now=now - timedelta(minutes=1),
        )
    with pytest.raises(RequestError):
        create_request(db, device, kind="more_time", subject=None, reason_code="other", now=now)
    later = now + timedelta(hours=1)
    assert create_request(
        db, device, kind="more_time", subject=None, reason_code="other", now=later
    )[1]
