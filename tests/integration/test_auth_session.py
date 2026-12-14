"""F5-2: server-side sessions (cookie flags, 12 h, logout) and CSRF on every write route."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import pytest
from fastapi import APIRouter, Form
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.ratelimit import LOGIN_LIMIT
from app.core.websession import SESSION_COOKIE, hash_session_id, load_web_session
from app.db.base import utcnow
from app.db.models import Parent, WebSession
from tests.integration.conftest import login

EMAIL = "me.an@lab.example"


@pytest.fixture(autouse=True)
def _parent(make_parent: Callable[[str], Parent]) -> Parent:
    return make_parent(EMAIL)


@pytest.fixture
def echo_client(client: TestClient) -> TestClient:
    """Add throwaway write routes to exercise the global CSRF middleware."""
    router = APIRouter()

    @router.post("/parent/echo")
    def echo_post(note: str = Form("")) -> dict[str, str]:
        return {"note": note}

    @router.delete("/parent/echo")
    def echo_delete() -> dict[str, str]:
        return {"ok": "1"}

    @router.post("/api/v1/echo")
    def agent_echo() -> dict[str, str]:
        return {"ok": "1"}

    client.app.include_router(router)  # type: ignore[attr-defined]
    return client


def test_login_sets_hardened_cookie(client: TestClient) -> None:
    """F5-2: cookie phiên HttpOnly, Secure, SameSite=Lax, hạn 12 giờ."""
    r = client.post("/auth/login", data={"email": EMAIL, "password": "lab-only-pass-123"})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    lowered = cookie.lower()
    assert "httponly" in lowered and "secure" in lowered and "samesite=lax" in lowered
    assert "max-age=43200" in lowered
    assert r.json()["role"] == "parent" and r.json()["csrf_token"]


def test_only_session_hash_is_stored(client: TestClient, db: Session) -> None:
    """F5-2: DB chỉ lưu băm của mã phiên, hết hạn sau đúng 12 giờ."""
    login(client, EMAIL)
    raw = client.cookies[SESSION_COOKIE]
    row = db.scalar(select(WebSession))
    assert row is not None
    assert row.id_hash == hash_session_id(raw) and raw not in row.id_hash
    assert row.expires_at - row.created_at == timedelta(hours=12)


def test_wrong_password_401_and_lockout_423(client: TestClient) -> None:
    """F5-1: sai mật khẩu → 401; lần sai thứ 5 → 423 khóa tạm."""
    for _ in range(4):
        r = client.post("/auth/login", data={"email": EMAIL, "password": "sai-mat-khau-01"})
        assert r.status_code == 401
    r = client.post("/auth/login", data={"email": EMAIL, "password": "sai-mat-khau-01"})
    assert r.status_code == 423
    r = client.post("/auth/login", data={"email": EMAIL, "password": "lab-only-pass-123"})
    assert r.status_code == 423


def test_login_rate_limited_per_ip(client: TestClient) -> None:
    """F5-1: quá nhiều lần đăng nhập từ một IP → 429."""
    for _ in range(LOGIN_LIMIT):
        client.post("/auth/login", data={"email": "x@lab.example", "password": "khong-quan-trong"})
    r = client.post("/auth/login", data={"email": EMAIL, "password": "lab-only-pass-123"})
    assert r.status_code == 429 and "retry-after" in r.headers


def test_login_rejects_cross_origin(client: TestClient) -> None:
    """F5-2: form đăng nhập gửi từ trang khác nguồn bị từ chối (login CSRF)."""
    r = client.post(
        "/auth/login",
        data={"email": EMAIL, "password": "lab-only-pass-123"},
        headers={"Origin": "https://attacker.invalid"},
    )
    assert r.status_code == 403


def test_logout_revokes_server_side(client: TestClient, db: Session) -> None:
    """F5-2: đăng xuất hủy phiên phía server — dùng lại cookie cũ cũng không vào được."""
    token = login(client, EMAIL)
    raw = client.cookies[SESSION_COOKIE]
    assert client.get("/auth/session").status_code == 200

    r = client.post("/auth/logout", headers={"X-CSRF-Token": token})
    assert r.status_code == 204
    assert load_web_session(db, raw) is None

    client.cookies.set(SESSION_COOKIE, raw)  # replay the stolen/old cookie
    assert client.get("/auth/session").status_code == 401


def test_logout_requires_csrf(client: TestClient) -> None:
    """F5-2: đăng xuất là thao tác ghi → cần CSRF."""
    login(client, EMAIL)
    assert client.post("/auth/logout").status_code == 403
    assert client.get("/auth/session").status_code == 200


def test_expired_session_rejected(client: TestClient, db: Session) -> None:
    """F5-2: phiên quá 12 giờ không dùng được."""
    login(client, EMAIL)
    row = db.scalar(select(WebSession))
    assert row is not None
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert client.get("/auth/session").status_code == 401


def test_new_session_id_on_each_login(client: TestClient) -> None:
    """F5-2: mỗi lần đăng nhập cấp mã phiên mới (chống session fixation)."""
    login(client, EMAIL)
    first = client.cookies[SESSION_COOKIE]
    client.cookies.clear()
    login(client, EMAIL)
    assert client.cookies[SESSION_COOKIE] != first


@pytest.mark.parametrize("method", ["post", "delete"])
def test_write_without_csrf_is_forbidden(echo_client: TestClient, method: str) -> None:
    """F5-2: POST/DELETE thiếu mã CSRF → 403 dù đã đăng nhập."""
    login(echo_client, EMAIL)
    assert getattr(echo_client, method)("/parent/echo").status_code == 403


def test_write_with_wrong_csrf_is_forbidden(echo_client: TestClient) -> None:
    """F5-2: mã CSRF sai → 403."""
    login(echo_client, EMAIL)
    r = echo_client.post("/parent/echo", headers={"X-CSRF-Token": "sai"})
    assert r.status_code == 403


def test_csrf_header_accepted(echo_client: TestClient) -> None:
    """F5-2: header X-CSRF-Token đúng (HTMX) → cho qua."""
    token = login(echo_client, EMAIL)
    r = echo_client.post("/parent/echo", data={"note": "hi"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and r.json() == {"note": "hi"}
    assert echo_client.delete("/parent/echo", headers={"X-CSRF-Token": token}).status_code == 200


def test_csrf_form_field_accepted_and_body_replayed(echo_client: TestClient) -> None:
    """F5-2: form thường gửi csrf_token trong thân → cho qua, route vẫn đọc được form."""
    token = login(echo_client, EMAIL)
    r = echo_client.post("/parent/echo", data={"note": "xin chào", "csrf_token": token})
    assert r.status_code == 200 and r.json() == {"note": "xin chào"}


def test_csrf_token_of_other_session_rejected(echo_client: TestClient) -> None:
    """F5-2: mã CSRF gắn với từng phiên — mã của phiên khác không dùng được."""
    other = login(echo_client, EMAIL)
    echo_client.cookies.clear()
    login(echo_client, EMAIL)
    r = echo_client.post("/parent/echo", headers={"X-CSRF-Token": other})
    assert r.status_code == 403


def test_write_without_session_is_forbidden(echo_client: TestClient) -> None:
    """F5-2: không có phiên → thao tác ghi bị chặn ở tầng CSRF."""
    assert echo_client.post("/parent/echo", headers={"X-CSRF-Token": "x"}).status_code == 403


def test_cross_origin_write_rejected_even_with_token(echo_client: TestClient) -> None:
    """F5-2: Origin khác host → 403."""
    token = login(echo_client, EMAIL)
    r = echo_client.post(
        "/parent/echo",
        headers={"X-CSRF-Token": token, "Origin": "https://attacker.invalid"},
    )
    assert r.status_code == 403


def test_agent_api_is_exempt(echo_client: TestClient) -> None:
    """F5-2: /api/v1 (agent, bearer token, không cookie) không dùng CSRF."""
    assert echo_client.post("/api/v1/echo").status_code == 200
