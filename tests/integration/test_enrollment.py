"""P-1/F5-4/F5-5/LO5: enrollment code → /api/v1/enroll → token refresh and revocation."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import CurrentDevice, enroll_limiter, refresh_limiter
from app.core.config import Settings
from app.core.device_tokens import issue_access_token
from app.db.base import utcnow
from app.db.models import AuditLog, Child, Device, EnrollCode, Parent, TokenRevocation
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
EMAIL_B = "nha.b@lab.example"
FINGERPRINT = "ab" * 32
AGENT = {"fingerprint": FINGERPRINT, "agent_version": "0.1.0"}


@pytest.fixture(autouse=True)
def _reset_limiters() -> None:
    enroll_limiter.reset()
    refresh_limiter.reset()


@pytest.fixture
def whoami_client(client: TestClient) -> TestClient:
    """Add a probe route that only needs a valid device token (stands in for heartbeat)."""
    app: FastAPI = client.app  # type: ignore[assignment]

    @app.get("/api/v1/_probe")
    def _probe(dev: CurrentDevice) -> dict[str, Any]:
        return {"device_id": dev.device_id, "child_id": dev.child_id}

    return client


@pytest.fixture
def family(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int]:
    make_parent(EMAIL_A)
    make_parent(EMAIL_B)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    r = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    return client, r.json()["id"]


def _code(client: TestClient, child_id: int) -> str:
    r = client.post(f"/parent/children/{child_id}/enroll-code")
    assert r.status_code == 201, r.text
    return r.json()["code"]


def _enroll(client: TestClient, code: str, **extra: Any) -> Any:
    return client.post("/api/v1/enroll", json={"code": code, **AGENT, **extra})


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_enroll_code_is_hashed_one_per_child_and_audited_as_consent(
    family: tuple[TestClient, int], db: Session
) -> None:
    """P-1/F5-5/LO5: mã 8 ký tự hạn 10', lưu băm; tạo mã = ghi nhận đồng ý (audit)."""
    client, child_id = family
    r = client.post(f"/parent/children/{child_id}/enroll-code")
    body = r.json()
    code = body["code"]
    assert len(code) == 8
    # Dashboard countdown starts from the server's clock (~600 s), not the phone's.
    assert 590 <= body["ttl_seconds"] <= 600
    rows = list(db.scalars(select(EnrollCode).where(EnrollCode.child_id == child_id)))
    assert len(rows) == 1 and rows[0].code_hash != code and len(rows[0].code_hash) == 64
    ttl = rows[0].expires_at - rows[0].created_at
    assert ttl == timedelta(minutes=10)

    audit = db.scalars(select(AuditLog).where(AuditLog.action == "enroll_code.create")).one()
    assert audit.actor_type == "parent" and audit.child_id == child_id
    assert code not in (audit.new_json or "")

    # A newer code cancels the older unused one.
    second = _code(client, child_id)
    db.expire_all()
    assert len(list(db.scalars(select(EnrollCode).where(EnrollCode.child_id == child_id)))) == 1
    assert _enroll(client, code).status_code == 400
    assert _enroll(client, second).status_code == 201


def test_enroll_code_requires_ownership_and_csrf(
    family: tuple[TestClient, int], db: Session, make_parent: Callable[[str], Parent]
) -> None:
    """F5-6/F5-2: không tạo được mã cho con nhà khác; thiếu CSRF bị chặn."""
    client, _ = family
    other = db.scalars(select(Parent).where(Parent.email == EMAIL_B)).one()
    foreign = Child(parent_id=other.id, nickname_enc=b"x", age_band="6-11")
    db.add(foreign)
    db.commit()
    assert client.post(f"/parent/children/{foreign.id}/enroll-code").status_code == 404
    token = client.headers.pop("X-CSRF-Token")
    assert client.post(f"/parent/children/{foreign.id}/enroll-code").status_code == 403
    client.headers["X-CSRF-Token"] = token


def test_enroll_returns_device_and_tokens_once(
    family: tuple[TestClient, int], whoami_client: TestClient, db: Session
) -> None:
    """P-1/F5-4: enroll trả device_id + cặp token; mã chỉ dùng 1 lần; audit device.enroll."""
    client, child_id = family
    code = _code(client, child_id)
    client.cookies.clear()  # the agent has no dashboard session
    r = _enroll(client, code.lower())
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["child_id"] == child_id
    assert body["access_expires_in"] == 900
    assert body["policy_version"] == 1  # default policy created with the child (F2-4)
    assert len(base64.b64decode(body["policy_verify_key"])) == 32  # Ed25519 public key
    assert abs(body["server_time"] - utcnow().timestamp()) < 5

    device = db.get(Device, body["device_id"])
    assert device is not None and device.child_id == child_id
    assert device.fingerprint_hash != FINGERPRINT  # keyed hash only (F5-5)
    assert device.refresh_hash != body["refresh_token"]

    probe = whoami_client.get("/api/v1/_probe", headers=_bearer(body["access_token"]))
    assert probe.json() == {"device_id": body["device_id"], "child_id": child_id}

    again = _enroll(client, code)
    assert again.status_code == 400
    assert again.json()["error"] == "invalid_code"

    audit = db.scalars(select(AuditLog).where(AuditLog.action == "device.enroll")).one()
    assert json.loads(audit.new_json or "{}")["consent_by_parent"] is not None
    for row in db.scalars(select(AuditLog)):  # NT2/F5-5: no secret ends up in the audit
        text = f"{row.old_json}{row.new_json}"
        assert body["refresh_token"] not in text and body["access_token"] not in text


def test_expired_or_unknown_code_is_rejected(family: tuple[TestClient, int], db: Session) -> None:
    """P-1: mã hết hạn sau 10 phút / mã sai → 400 invalid_code (cùng thông báo)."""
    client, child_id = family
    code = _code(client, child_id)
    row = db.scalars(select(EnrollCode)).one()
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    for bad in (code, "ZZZZZZZZ", "not-a-code"):
        r = _enroll(client, bad)
        assert r.status_code in (400, 422)
        if r.status_code == 400:
            assert r.json()["error"] == "invalid_code"
    assert db.scalar(select(Device)) is None


def test_enroll_rejects_raw_machine_id_and_extra_fields(family: tuple[TestClient, int]) -> None:
    """NT2: fingerprint phải là băm SHA-256, không nhận định danh máy thô hay trường lạ."""
    client, child_id = family
    code = _code(client, child_id)
    r = client.post(
        "/api/v1/enroll", json={"code": code, "fingerprint": "MY-PC", "agent_version": "0.1.0"}
    )
    assert r.status_code == 422
    assert _enroll(client, code, hostname="PC-cua-Bin").status_code == 422
    assert _enroll(client, code).status_code == 201  # code was not burnt by bad requests


def test_enroll_rate_limited(family: tuple[TestClient, int]) -> None:
    """F5-1: dò mã ghép bị giới hạn tốc độ theo IP."""
    client, _ = family
    statuses = [_enroll(client, "ZZZZZZZZ").status_code for _ in range(11)]
    assert statuses[:10] == [400] * 10 and statuses[10] == 429


def test_refresh_rotates_and_old_refresh_dies(
    family: tuple[TestClient, int], whoami_client: TestClient, db: Session
) -> None:
    """F5-4: refresh xoay vòng — refresh cũ vô hiệu; access cũ gửi kèm bị đưa vào danh sách
    thu hồi."""
    client, child_id = family
    first = _enroll(client, _code(client, child_id)).json()
    dev = first["device_id"]
    r = client.post(
        "/api/v1/token/refresh",
        json={"device_id": dev, "refresh_token": first["refresh_token"]},
        headers=_bearer(first["access_token"]),
    )
    assert r.status_code == 200, r.text
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert second["access_token"] != first["access_token"]

    reuse = client.post(
        "/api/v1/token/refresh", json={"device_id": dev, "refresh_token": first["refresh_token"]}
    )
    assert reuse.status_code == 401 and reuse.json()["error"] == "invalid_refresh"

    old = whoami_client.get("/api/v1/_probe", headers=_bearer(first["access_token"]))
    assert old.status_code == 401 and old.json()["error"] == "token_revoked"
    assert db.scalar(select(TokenRevocation).where(TokenRevocation.device_id == dev)) is not None
    ok = whoami_client.get("/api/v1/_probe", headers=_bearer(second["access_token"]))
    assert ok.status_code == 200


def test_revoked_device_cannot_use_or_refresh_tokens(
    family: tuple[TestClient, int], whoami_client: TestClient
) -> None:
    """F5-4: phụ huynh gỡ thiết bị → access bị từ chối, refresh trả 401 device_revoked."""
    client, child_id = family
    tokens = _enroll(client, _code(client, child_id)).json()
    dev = tokens["device_id"]
    assert client.delete(f"/parent/devices/{dev}").status_code == 204

    probe = whoami_client.get("/api/v1/_probe", headers=_bearer(tokens["access_token"]))
    assert probe.status_code == 401 and probe.json()["error"] == "device_revoked"
    assert probe.headers["WWW-Authenticate"] == "Bearer"
    r = client.post(
        "/api/v1/token/refresh", json={"device_id": dev, "refresh_token": tokens["refresh_token"]}
    )
    assert r.status_code == 401 and r.json()["error"] == "device_revoked"


def test_expired_and_missing_tokens(
    family: tuple[TestClient, int], whoami_client: TestClient, api_settings: Settings
) -> None:
    """F5-4: access quá 15 phút → token_expired; thiếu/sai token → invalid_token."""
    client, child_id = family
    body = _enroll(client, _code(client, child_id)).json()
    stale, _ = issue_access_token(
        api_settings.hmac_key_bytes,
        body["device_id"],
        child_id,
        utcnow() - timedelta(minutes=16),
    )
    r = whoami_client.get("/api/v1/_probe", headers=_bearer(stale))
    assert r.status_code == 401 and r.json()["error"] == "token_expired"
    for headers in ({}, {"Authorization": "Basic abc"}, _bearer("v1.x.y")):
        r = whoami_client.get("/api/v1/_probe", headers=headers)
        assert r.status_code == 401 and r.json()["error"] == "invalid_token"


def test_reenroll_same_machine_replaces_old_device(
    family: tuple[TestClient, int], db: Session
) -> None:
    """F5-4: cài lại agent trên cùng máy → thiết bị cũ bị thu hồi, không còn token sống."""
    client, child_id = family
    first = _enroll(client, _code(client, child_id)).json()
    second = _enroll(client, _code(client, child_id)).json()
    db.expire_all()
    old = db.get(Device, first["device_id"])
    assert old is not None and old.revoked_at is not None and old.refresh_hash is None
    new = db.get(Device, second["device_id"])
    assert new is not None and new.revoked_at is None
    assert new.fingerprint_hash == old.fingerprint_hash
