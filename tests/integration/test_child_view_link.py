"""D-009/NT5/F3-3: nút "Xem cả tuần" trên khay → link child-view dùng một lần, hạn 5 phút,
chỉ đọc dữ liệu của đúng trẻ đó; server chỉ lưu băm của link."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import child_view_link_limiter, enroll_limiter
from app.db.base import utcnow
from app.db.models import AuditLog, ChildViewLink, Device, Parent
from app.services.retention import apply_retention
from service.ipc import child_view_linker
from sync.client import AgentClient, enroll
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"


@pytest.fixture
def agent(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[dict[str, str], int]:
    enroll_limiter.reset()
    child_view_link_limiter.reset()
    make_parent(EMAIL_A)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_id = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"}).json()[
        "id"
    ]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    tokens = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "ab" * 32, "agent_version": "0.1.0"}
    ).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}, child_id


@pytest.fixture
def browser(client: TestClient) -> TestClient:
    """The child's own browser: no parent cookie."""
    return TestClient(client.app, base_url="https://testserver")


def _link(client: TestClient, auth: dict[str, str]) -> dict:
    r = client.post("/api/v1/child-view-link", headers=auth)
    assert r.status_code == 201, r.text
    return r.json()


def test_link_opens_read_only_child_view_once(
    client: TestClient, browser: TestClient, agent: tuple[dict[str, str], int], db: Session
) -> None:
    """D-009/NT5: link mở đúng child-view của trẻ (chỉ đọc), chỉ dùng được 1 lần."""
    auth, child_id = agent
    body = _link(client, auth)
    assert body["path"].startswith("/cv/") and 290 <= body["ttl_seconds"] <= 300

    r = browser.get(body["path"], follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/child-view"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in r.headers["cache-control"]
    assert browser.get("/child/me").json()["nickname"] == "Bin"
    assert browser.get("/parent/children").status_code == 403  # child view only, no parent API

    again = TestClient(client.app, base_url="https://testserver")
    reused = again.get(body["path"], follow_redirects=False)
    assert reused.headers["location"] == "/login?link=expired"

    audit = db.scalars(select(AuditLog).where(AuditLog.action == "child_view.open")).one()
    assert audit.actor_type == "device" and audit.child_id == child_id


def test_only_the_hash_is_stored_and_new_link_cancels_old(
    client: TestClient, browser: TestClient, agent: tuple[dict[str, str], int], db: Session
) -> None:
    """F5-5: server chỉ lưu SHA-256 của link; xin link mới thì link cũ chưa dùng hết hiệu lực."""
    auth, _ = agent
    first = _link(client, auth)["path"]
    second = _link(client, auth)["path"]
    rows = list(db.scalars(select(ChildViewLink)))
    assert len(rows) == 1
    raw = second.removeprefix("/cv/")
    assert rows[0].token_hash != raw and len(rows[0].token_hash) == 64
    assert browser.get(first, follow_redirects=False).headers["location"] == "/login?link=expired"
    assert browser.get(second, follow_redirects=False).headers["location"] == "/child-view"


def test_expired_link_and_removed_device_are_refused(
    client: TestClient, browser: TestClient, agent: tuple[dict[str, str], int], db: Session
) -> None:
    """NT5, D-009: quá 5 phút, hoặc phụ huynh đã gỡ máy → link không mở được."""
    auth, _ = agent
    path = _link(client, auth)["path"]
    row = db.scalars(select(ChildViewLink)).one()
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert browser.get(path, follow_redirects=False).headers["location"] == "/login?link=expired"

    path = _link(client, auth)["path"]
    device = db.scalars(select(Device)).one()
    device.revoked_at = utcnow()
    db.commit()
    assert browser.get(path, follow_redirects=False).headers["location"] == "/login?link=expired"
    assert browser.get("/child/me").status_code in (401, 403)


def test_link_needs_device_token_and_bad_links_explain_in_plain_words(
    client: TestClient, browser: TestClient, agent: tuple[dict[str, str], int]
) -> None:
    """NT5, D-009: không có token thiết bị → 401; link sai → trang báo hết hạn bằng lời dễ hiểu."""
    assert client.post("/api/v1/child-view-link").status_code == 401
    for bad in ("/cv/khong-co", "/cv/" + "x" * 300):
        assert browser.get(bad, follow_redirects=False).headers["location"] == (
            "/login?link=expired"
        )
    page = browser.get("/login?link=expired").text
    assert "Xem cả tuần" in page and "cv-link-expired" in page
    assert "cv-link-expired" not in browser.get("/login").text


def test_tray_button_end_to_end_with_real_agent_client(
    make_parent: Callable[[str], Parent], client: TestClient, browser: TestClient
) -> None:
    """NT5, D-009 đầu-cuối: AgentClient thật (service) xin link → URL = server đã ghim + /cv/… →
    trình duyệt của trẻ mở được child-view của đúng trẻ."""
    enroll_limiter.reset()
    child_view_link_limiter.reset()
    make_parent(EMAIL_A)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    child_id = client.post("/parent/children", json={"nickname": "Na", "age_band": "6-11"}).json()[
        "id"
    ]
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    http = TestClient(client.app, base_url="https://testserver")
    creds, info = enroll("https://testserver", code, "ca", "pin", "ef" * 32, http)  # type: ignore[arg-type]
    api = AgentClient(creds, None, http, access_expires_in=info.access_expires_in)  # type: ignore[arg-type]

    link = child_view_linker(api)()
    assert link["url"].startswith("https://testserver/cv/") and link["ttl_seconds"] > 0
    path = link["url"].removeprefix("https://testserver")
    assert browser.get(path, follow_redirects=False).headers["location"] == "/child-view"
    assert browser.get("/child/me").json()["nickname"] == "Na"
    http.close()


def test_retention_removes_expired_links(
    client: TestClient, agent: tuple[dict[str, str], int], db: Session
) -> None:
    """NT2: link hết hạn bị job dọn dẹp xóa."""
    auth, _ = agent
    _link(client, auth)
    assert apply_retention(db, 90)["child_view_link"] == 0
    counts = apply_retention(db, 90, now=utcnow() + timedelta(minutes=6))
    db.commit()
    assert counts["child_view_link"] == 1
    assert db.scalar(select(ChildViewLink)) is None
