"""Integration tests for security headers, password change, session pruning and rate limits."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.ratelimit import SENSITIVE_LIMIT
from app.core.websession import create_web_session
from app.db.base import utcnow
from app.db.models import AuditLog, WebSession
from app.main import create_app
from tests.integration.conftest import PARENT_PASSWORD, login


def test_security_headers_on_html_api_and_static(client: TestClient) -> None:
    """F5-2, CAM3: header bảo mật; CSP chỉ cho script từ chính server; trang HTML không lưu
    cache."""
    html_res = client.get("/login")
    assert html_res.status_code == 200
    assert html_res.headers["x-content-type-options"] == "nosniff"
    assert html_res.headers["x-frame-options"] == "DENY"
    assert html_res.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in html_res.headers["permissions-policy"]
    assert "script-src 'self'" in html_res.headers["content-security-policy"]
    assert "strict-transport-security" in html_res.headers
    assert html_res.headers["cache-control"] == "no-store"

    static_res = client.get("/static/js/login.js")
    assert static_res.status_code == 200
    assert static_res.headers["cache-control"] == "public, max-age=3600"
    assert static_res.headers["x-content-type-options"] == "nosniff"


def test_change_password_revokes_other_sessions_and_rotates_current(
    api_settings, api_engine, db: Session, make_parent
) -> None:
    """F5-2: đổi mật khẩu → hủy phiên ở trình duyệt khác, cấp phiên mới cho phiên hiện tại."""
    parent = make_parent("pw-change@example.com")
    app = create_app(api_settings)

    with (
        TestClient(app, base_url="https://testserver") as browser_a,
        TestClient(app, base_url="https://testserver") as browser_b,
    ):
        csrf_a = login(browser_a, parent.email)
        login(browser_b, parent.email)
        assert browser_b.get("/auth/session").status_code == 200

        # Wrong current password -> 403
        r_wrong = browser_a.post(
            "/auth/password",
            headers={"X-CSRF-Token": csrf_a},
            json={
                "current_password": "wrong-password-123",
                "new_password": "new-strong-password-1",
            },
        )
        assert r_wrong.status_code == 403

        # Too short new password -> 422
        r_short = browser_a.post(
            "/auth/password",
            headers={"X-CSRF-Token": csrf_a},
            json={"current_password": PARENT_PASSWORD, "new_password": "short"},
        )
        assert r_short.status_code == 422

        # Same password -> 422
        r_same = browser_a.post(
            "/auth/password",
            headers={"X-CSRF-Token": csrf_a},
            json={"current_password": PARENT_PASSWORD, "new_password": PARENT_PASSWORD},
        )
        assert r_same.status_code == 422

        # Valid password change -> 200 + fresh CSRF token
        new_pw = "new-strong-password-2026"
        r_ok = browser_a.post(
            "/auth/password",
            headers={"X-CSRF-Token": csrf_a},
            json={"current_password": PARENT_PASSWORD, "new_password": new_pw},
        )
        assert r_ok.status_code == 200
        new_csrf = r_ok.json()["csrf_token"]
        assert new_csrf and new_csrf != csrf_a

        # Current browser stays logged in; other browser is immediately revoked
        assert browser_a.get("/auth/session").status_code == 200
        assert browser_b.get("/auth/session").status_code == 401

        # Old password no longer logs in; new password does
        r_old = browser_b.post(
            "/auth/login", data={"email": parent.email, "password": PARENT_PASSWORD}
        )
        assert r_old.status_code == 401
        login(browser_b, parent.email, password=new_pw)

    db.expire_all()
    audit_actions = list(db.scalars(select(AuditLog.action).where(AuditLog.actor_id == parent.id)))
    assert "auth.password_change" in audit_actions


def test_login_prunes_expired_sessions(client: TestClient, db: Session, make_parent) -> None:
    """F5-2: đăng nhập dọn các phiên đã hết hạn phía server."""
    parent = make_parent("prune@example.com")
    past = utcnow() - timedelta(hours=24)
    _, expired_row = create_web_session(db, "parent", parent_id=parent.id, now=past)
    db.commit()
    expired_id = expired_row.id_hash

    login(client, parent.email)
    db.expire_all()
    assert db.get(WebSession, expired_id) is None


def test_sensitive_endpoint_rate_limited(client: TestClient, make_parent) -> None:
    """F5-1: thử mật khẩu liên tục ở endpoint nhạy cảm → 429 kèm Retry-After."""
    parent = make_parent("ratelimit-pw@example.com")
    csrf = login(client, parent.email)

    for _ in range(SENSITIVE_LIMIT):
        res = client.post(
            "/auth/password",
            headers={"X-CSRF-Token": csrf},
            json={
                "current_password": "wrong-password-123",
                "new_password": "new-strong-password-1",
            },
        )
        assert res.status_code == 403

    blocked = client.post(
        "/auth/password",
        headers={"X-CSRF-Token": csrf},
        json={"current_password": "wrong-password-123", "new_password": "new-strong-password-1"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
