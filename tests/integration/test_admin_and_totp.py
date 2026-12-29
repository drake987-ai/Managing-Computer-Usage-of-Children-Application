"""Integration tests for Admin category CRUD (2A, F5-6) and optional TOTP 2FA (5B, F5 bonus)."""

from __future__ import annotations

from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.ratelimit import login_limiter
from app.core.totp import totp_code
from app.db.models import AuditLog, Parent
from app.main import create_app
from tests.integration.conftest import PARENT_PASSWORD, login

ADMIN_EMAIL = "admin@lab.example"
PARENT_EMAIL = "parent@lab.example"


@pytest.fixture
def admin_client(api_settings: Settings, api_engine: Engine) -> Iterator[TestClient]:
    settings = api_settings.model_copy(update={"admin_emails": ADMIN_EMAIL})
    login_limiter.reset()
    with TestClient(create_app(settings), base_url="https://testserver") as c:
        yield c
    login_limiter.reset()


def test_admin_categories_crud_and_isolation(
    admin_client: TestClient,
    make_parent: Callable[[str], Parent],
    db: Session,
) -> None:
    """F5-6, F2-4: chỉ admin sửa được bảng phân loại tên miền; phụ huynh thường → 403."""
    make_parent(ADMIN_EMAIL)
    make_parent(PARENT_EMAIL)

    # Normal parent creates a child, and CANNOT access /admin/categories (403)
    csrf_p = login(admin_client, PARENT_EMAIL)
    r_child = admin_client.post(
        "/parent/children",
        json={"nickname": "Bin", "age_band": "6-11"},
        headers={"X-CSRF-Token": csrf_p},
    )
    assert r_child.status_code == 201
    child_id = r_child.json()["id"]

    sess_p = admin_client.get("/auth/session").json()
    assert sess_p["is_admin"] is False
    assert sess_p["totp_enabled"] is False
    assert admin_client.get("/admin/categories").status_code == 403

    # Admin logs in
    csrf_a = login(admin_client, ADMIN_EMAIL)
    sess_a = admin_client.get("/auth/session").json()
    assert sess_a["is_admin"] is True

    # Admin still cannot read another family's child (F5-6 isolation)
    assert admin_client.get(f"/parent/children/{child_id}/policy").status_code == 404

    # Upsert new domain
    r_create = admin_client.post(
        "/admin/categories",
        json={"domain": "HocTap.Example.", "category": "education"},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_create.status_code == 200
    assert r_create.json() == {
        "domain": "hoctap.example",
        "category": "education",
        "source": "simulated",
    }

    # Update existing domain
    r_update = admin_client.post(
        "/admin/categories",
        json={"domain": "hoctap.example", "category": "entertainment"},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_update.status_code == 200
    assert r_update.json()["category"] == "entertainment"

    # F2-9: age_inappropriate rejects non-reserved TLD, accepts .test
    r_bad = admin_client.post(
        "/admin/categories",
        json={"domain": "real-site.com", "category": "age_inappropriate"},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_bad.status_code == 422
    r_ok = admin_client.post(
        "/admin/categories",
        json={"domain": "adult-demo.test", "category": "age_inappropriate"},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["source"] == "simulated"

    # List & filter
    r_list = admin_client.get("/admin/categories", params={"q": "hoctap"})
    assert r_list.status_code == 200
    assert r_list.json()["total"] == 1
    assert r_list.json()["items"][0]["domain"] == "hoctap.example"

    # Delete domain
    r_del = admin_client.delete(
        "/admin/categories/hoctap.example",
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_del.status_code == 204
    assert (
        admin_client.delete(
            "/admin/categories/hoctap.example",
            headers={"X-CSRF-Token": csrf_a},
        ).status_code
        == 404
    )

    # Audit log recorded both upsert and delete
    actions = list(db.scalars(select(AuditLog.action)))
    assert "admin.category_upsert" in actions
    assert "admin.category_delete" in actions


def test_optional_totp_2fa_full_lifecycle(
    client: TestClient,
    make_parent: Callable[[str], Parent],
    db: Session,
) -> None:
    """F5-1: TOTP 2FA tùy chọn — tắt mặc định, bật cần đúng mật khẩu + mã, rồi tắt lại."""
    make_parent(PARENT_EMAIL)
    csrf = login(client, PARENT_EMAIL)

    # Off by default
    assert client.get("/auth/session").json()["totp_enabled"] is False

    # Setup generates a secret without activating
    setup = client.post("/auth/totp/setup", headers={"X-CSRF-Token": csrf})
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")
    assert client.get("/auth/session").json()["totp_enabled"] is False

    # Wrong password -> 403; wrong code -> 422
    bad_pw = client.post(
        "/auth/totp/enable",
        json={"password": "wrong-password-123", "secret": secret, "code": totp_code(secret)},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_pw.status_code == 403

    bad_code = client.post(
        "/auth/totp/enable",
        json={"password": PARENT_PASSWORD, "secret": secret, "code": "000000"},
        headers={"X-CSRF-Token": csrf},
    )
    if totp_code(secret) != "000000":
        assert bad_code.status_code == 422

    # Valid enable -> stores encrypted blob and sets totp_enabled=True
    ok_enable = client.post(
        "/auth/totp/enable",
        json={"password": PARENT_PASSWORD, "secret": secret, "code": totp_code(secret)},
        headers={"X-CSRF-Token": csrf},
    )
    assert ok_enable.status_code == 200 and ok_enable.json() == {"totp_enabled": True}
    assert client.get("/auth/session").json()["totp_enabled"] is True

    parent_row = db.scalar(select(Parent).where(Parent.email == PARENT_EMAIL))
    assert parent_row is not None and parent_row.totp_secret_enc is not None
    assert secret.encode() not in parent_row.totp_secret_enc

    # Logout, then try login without TOTP -> 401 with totp_required=True
    client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    r_need = client.post("/auth/login", data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD})
    assert r_need.status_code == 401
    assert r_need.json()["totp_required"] is True

    # Login with wrong TOTP -> 401
    wrong = "999999" if totp_code(secret) != "999999" else "111111"
    r_wrong = client.post(
        "/auth/login",
        data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD, "totp_code": wrong},
    )
    assert r_wrong.status_code == 401
    assert r_wrong.json()["totp_required"] is True

    # Login with valid TOTP -> 200
    r_ok = client.post(
        "/auth/login",
        data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD, "totp_code": totp_code(secret)},
    )
    assert r_ok.status_code == 200
    csrf2 = r_ok.json()["csrf_token"]

    # Disable TOTP -> password-only login works again
    r_dis = client.post(
        "/auth/totp/disable",
        json={"password": PARENT_PASSWORD, "code": totp_code(secret)},
        headers={"X-CSRF-Token": csrf2},
    )
    assert r_dis.status_code == 200 and r_dis.json() == {"totp_enabled": False}
    client.post("/auth/logout", headers={"X-CSRF-Token": csrf2})

    r_plain = client.post("/auth/login", data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD})
    assert r_plain.status_code == 200


def test_totp_wrong_code_triggers_lockout(
    client: TestClient,
    make_parent: Callable[[str], Parent],
) -> None:
    """F5-1: sai mã TOTP 5 lần → khóa tạm như sai mật khẩu."""
    make_parent(PARENT_EMAIL)
    csrf = login(client, PARENT_EMAIL)
    secret = client.post("/auth/totp/setup", headers={"X-CSRF-Token": csrf}).json()["secret"]
    client.post(
        "/auth/totp/enable",
        json={"password": PARENT_PASSWORD, "secret": secret, "code": totp_code(secret)},
        headers={"X-CSRF-Token": csrf},
    )
    client.post("/auth/logout", headers={"X-CSRF-Token": csrf})

    wrong = "123123" if totp_code(secret) != "123123" else "654654"
    for _ in range(4):
        r = client.post(
            "/auth/login",
            data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD, "totp_code": wrong},
        )
        assert r.status_code == 401
    r5 = client.post(
        "/auth/login",
        data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD, "totp_code": wrong},
    )
    assert r5.status_code == 423
