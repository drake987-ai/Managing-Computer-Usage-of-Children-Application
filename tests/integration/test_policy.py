"""F4-3/F2-4/D-003: signed immutable policy versions, parent edits, GET /api/v1/policy."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter
from app.core.signing import verify_document
from app.db.models import AuditLog, Child, Parent, Policy
from app.services.policy import DEFAULT_POLICY_PATH
from tests.integration.conftest import login

EMAIL_A = "nha.a@lab.example"
EMAIL_B = "nha.b@lab.example"
AGENT = {"fingerprint": "cd" * 32, "agent_version": "0.1.0"}


@pytest.fixture
def family(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int]:
    enroll_limiter.reset()
    make_parent(EMAIL_A)
    make_parent(EMAIL_B)
    client.headers["X-CSRF-Token"] = login(client, EMAIL_A)
    r = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    return client, r.json()["id"]


def _enroll(client: TestClient, child_id: int) -> dict[str, Any]:
    code = client.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    r = client.post("/api/v1/enroll", json={"code": code, **AGENT})
    assert r.status_code == 201, r.text
    return r.json()


def _body(**changes: Any) -> dict[str, Any]:
    raw = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    raw.update(changes)
    return raw


def test_new_child_gets_signed_default_policy_v1(
    family: tuple[TestClient, int], db: Session
) -> None:
    """F2-4/F4-3: tạo trẻ → có ngay policy mặc định 6–11 v1, đã ký, ghi audit."""
    client, child_id = family
    r = client.get(f"/parent/children/{child_id}/policy")
    assert r.status_code == 200, r.text
    assert r.json()["version"] == 1
    assert r.json()["body"]["quota"] == {"weekday_min": 90, "weekend_min": 120}
    audit = db.scalars(select(AuditLog).where(AuditLog.action == "policy.create")).one()
    assert audit.actor_type == "parent" and json.loads(audit.new_json or "{}") == {"version": 1}


def test_agent_gets_latest_policy_and_verifies_signature(family: tuple[TestClient, int]) -> None:
    """F4-3/D-003: agent nhận policy mới nhất, kiểm chữ ký bằng khóa công khai lúc enroll;
    policy bị sửa trên đường truyền/cache bị phát hiện."""
    client, child_id = family
    tokens = _enroll(client, child_id)
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}

    r = client.get("/api/v1/policy", headers=auth)
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["version"] == 1 and doc["child_id"] == child_id
    assert doc["set_by"] == "PH"  # NT4: who set the rules
    assert verify_document(tokens["policy_verify_key"], doc)
    doc["body"]["quota"]["weekday_min"] = 1440
    assert not verify_document(tokens["policy_verify_key"], doc)

    assert client.get("/api/v1/policy").status_code == 401


def test_edit_creates_new_version_old_one_unchanged(
    family: tuple[TestClient, int], db: Session
) -> None:
    """F4-3: sửa luật = tạo version mới; version cũ giữ nguyên byte-for-byte."""
    client, child_id = family
    v1 = db.scalars(select(Policy).where(Policy.child_id == child_id)).one()
    v1_doc, v1_sig = v1.body_json, v1.signature

    r = client.post(
        f"/parent/children/{child_id}/policy",
        json=_body(quota={"weekday_min": 60, "weekend_min": 90}),
    )
    assert r.status_code == 201, r.text
    assert r.json()["version"] == 2

    # Renaming the parent later must not break the old signatures.
    parent = db.scalars(select(Parent).where(Parent.email == EMAIL_A)).one()
    parent.display_name = "Bố Nam"
    db.commit()

    db.expire_all()
    rows = list(db.scalars(select(Policy).where(Policy.child_id == child_id)))
    assert [p.version for p in sorted(rows, key=lambda p: p.version)] == [1, 2]
    again = db.get(Policy, v1.id)
    assert again is not None and (again.body_json, again.signature) == (v1_doc, v1_sig)

    tokens = _enroll(client, child_id)
    assert tokens["policy_version"] == 2
    doc = client.get(
        "/api/v1/policy", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    ).json()
    assert doc["version"] == 2 and doc["body"]["quota"]["weekday_min"] == 60
    assert doc["set_by"] == "PH"  # name at the time this version was set
    assert verify_document(tokens["policy_verify_key"], doc)

    audit = db.scalars(
        select(AuditLog).where(AuditLog.action == "policy.create").order_by(AuditLog.id.desc())
    ).first()
    assert audit is not None
    assert json.loads(audit.old_json or "{}") == {
        "version": 1,
        "changes": {"quota.weekday_min": 90, "quota.weekend_min": 120},
    }
    assert json.loads(audit.new_json or "{}") == {
        "version": 2,
        "changes": {"quota.weekday_min": 60, "quota.weekend_min": 90},
    }


def test_invalid_policy_is_rejected_before_signing(
    family: tuple[TestClient, int], db: Session
) -> None:
    """F4-3/NT2: luật chứa URL hoặc trường lạ → 422, không tạo version."""
    client, child_id = family
    bad_domain = _body(domains={"block": ["https://x.example/a"], "allow": []})
    assert client.post(f"/parent/children/{child_id}/policy", json=bad_domain).status_code == 422
    extra = _body(note="x")
    assert client.post(f"/parent/children/{child_id}/policy", json=extra).status_code == 422
    assert len(list(db.scalars(select(Policy).where(Policy.child_id == child_id)))) == 1


def test_policy_scoped_to_family_and_device(family: tuple[TestClient, int], db: Session) -> None:
    """F5-6: PH khác nhà không xem/sửa policy; thiếu CSRF bị chặn."""
    client, child_id = family
    other = db.scalars(select(Parent).where(Parent.email == EMAIL_B)).one()
    foreign = Child(parent_id=other.id, nickname_enc=b"x", age_band="6-11")
    db.add(foreign)
    db.commit()
    assert client.get(f"/parent/children/{foreign.id}/policy").status_code == 404
    assert client.post(f"/parent/children/{foreign.id}/policy", json=_body()).status_code == 404
    token = client.headers.pop("X-CSRF-Token")
    assert client.post(f"/parent/children/{child_id}/policy", json=_body()).status_code == 403
    client.headers["X-CSRF-Token"] = token


def test_child_without_policy_answers_no_policy(
    family: tuple[TestClient, int], db: Session
) -> None:
    """F4-3: trẻ chưa có policy → 404 no_policy (agent giữ policy cache cũ)."""
    client, child_id = family
    tokens = _enroll(client, child_id)
    for row in db.scalars(select(Policy).where(Policy.child_id == child_id)):
        db.delete(row)
    db.commit()
    r = client.get("/api/v1/policy", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert r.status_code == 404 and r.json()["error"] == "no_policy"
