"""F4-4/NT5: audit read API for parents and child-view, scoped against IDOR (F5-6)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.websession import SESSION_COOKIE, create_web_session
from app.db.models import Parent
from app.services.policy import DEFAULT_POLICY_PATH
from tests.integration.conftest import login

EMAIL_A = "audit.a@lab.example"
EMAIL_B = "audit.b@lab.example"


def _policy(**changes: Any) -> dict[str, Any]:
    raw = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    raw.update(changes)
    return raw


@pytest.fixture
def setup(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int, int]:
    """Two families with one child each; A changes a rule. Client ends logged out."""
    make_parent(EMAIL_A)
    make_parent(EMAIL_B)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_B)
    child_b = client.post("/parent/children", json={"nickname": "Bo", "age_band": "6-11"})
    client.cookies.clear()
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_a = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"})
    r = client.post(
        f"/parent/children/{child_a.json()['id']}/policy",
        json=_policy(quota={"weekday_min": 60, "weekend_min": 120}, safesearch=True),
    )
    assert r.status_code == 201, r.text
    client.cookies.clear()
    del client.headers["X-CSRF-Token"]
    return client, child_a.json()["id"], child_b.json()["id"]


def test_parent_reads_who_when_ip_old_new(setup: tuple[TestClient, int, int]) -> None:
    """F4-4: parent xem được ai, lúc nào, IP nào, giá trị cũ & mới — mới nhất trước."""
    client, child_a, _ = setup
    login(client, EMAIL_A)
    r = client.get("/parent/audit")
    assert r.status_code == 200, r.text
    page = r.json()
    actions = [e["action"] for e in page["items"]]
    assert actions == ["policy.create", "policy.create", "child.create"]
    assert page["total"] == 3
    latest = page["items"][0]
    assert latest["actor_type"] == "parent" and latest["actor"] == "PH"
    assert latest["ip"] and latest["ts"]
    assert latest["old"] == {"version": 1, "changes": {"quota.weekday_min": 90}}
    assert latest["new"] == {"version": 2, "changes": {"quota.weekday_min": 60}}
    assert latest["details"] == ["Thời gian dùng máy ngày thường: 90 → 60 phút."]
    assert all(e["child_id"] == child_a for e in page["items"])


def test_parent_audit_is_scoped_and_paginated(setup: tuple[TestClient, int, int]) -> None:
    """F5-6: parent B không thấy audit của nhà A, kể cả khi truyền child_id của A."""
    client, child_a, child_b = setup
    login(client, EMAIL_B)
    own = client.get("/parent/audit").json()
    assert own["total"] == 2 and all(e["child_id"] == child_b for e in own["items"])
    assert client.get(f"/parent/audit?child_id={child_a}").json()["total"] == 0
    first = client.get("/parent/audit?page=1&page_size=1").json()
    assert len(first["items"]) == 1 and first["total"] == 2


def test_child_view_sees_own_log_in_plain_words(
    setup: tuple[TestClient, int, int], db: Session
) -> None:
    """NT5: trẻ xem nhật ký thay đổi luật của chính mình, không lộ IP/mã tài khoản."""
    client, child_a, _ = setup
    raw, _ = create_web_session(db, "child_view", child_id=child_a)
    db.commit()
    client.cookies.set(SESSION_COOKIE, raw)
    r = client.get("/child/audit")
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert [e["action"] for e in items] == ["policy.create", "policy.create", "child.create"]
    assert set(items[0]) == {"id", "ts", "who", "action", "summary", "details"}
    assert items[0]["who"] == "PH"
    assert items[0]["summary"] == "Luật được cập nhật (phiên bản 2)."
    assert items[1]["summary"] == "Đặt luật đầu tiên cho em."
    assert "ip" not in r.text and "actor_id" not in r.text


def test_audit_routes_enforce_roles(setup: tuple[TestClient, int, int], db: Session) -> None:
    """F5-6: mỗi vai trò chỉ vào route audit của mình; chưa đăng nhập → 401."""
    client, child_a, _ = setup
    assert client.get("/parent/audit").status_code == 401
    assert client.get("/child/audit").status_code == 401
    login(client, EMAIL_A)
    assert client.get("/child/audit").status_code == 403
    client.cookies.clear()
    raw, _ = create_web_session(db, "child_view", child_id=child_a)
    db.commit()
    client.cookies.set(SESSION_COOKIE, raw)
    assert client.get("/parent/audit").status_code == 403


def test_policy_entries_keep_name_at_time_rule_was_set(
    setup: tuple[TestClient, int, int], db: Session
) -> None:
    """NT4/NT5: đổi tên PH sau này — dòng đổi luật vẫn ghi tên lúc đặt luật (khớp policy đã ký)."""
    client, child_a, _ = setup
    parent = db.scalars(select(Parent).where(Parent.email == EMAIL_A)).one()
    parent.display_name = "Mẹ Lan"
    db.commit()
    raw, _ = create_web_session(db, "child_view", child_id=child_a)
    db.commit()
    client.cookies.set(SESSION_COOKIE, raw)
    who = {e["action"]: e["who"] for e in reversed(client.get("/child/audit").json()["items"])}
    assert who["policy.create"] == "PH"  # name signed into the policy
    assert who["child.create"] == "Mẹ Lan"  # no frozen name → current name
