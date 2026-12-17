"""Demo seed script (D-2): parent, 2 children 6-11, signed default policy, enroll code."""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from passlib.hash import argon2
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, decode_b64_key
from app.core.crypto import NICKNAME, FieldCipher, keyed_hash
from app.core.signing import policy_verify_key_b64, verify_document
from app.db.models import AuditLog, Child, EnrollCode, Parent, Policy
from app.db.session import make_engine, make_session_factory
from app.services.policy import DEFAULT_POLICY_PATH, signed_document
from server.scripts import gen_secrets, seed

REPO_ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "lab-only-pass-123"


def _b64() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    private_path, _ = gen_secrets.write_keypair(tmp_path / "secrets")
    return Settings(
        _env_file=None,
        env="test",
        db_url=f"sqlite:///{(tmp_path / 'ogk.db').as_posix()}",
        aes_key=_b64(),
        hmac_secret=_b64(),
        session_secret=_b64(),
        policy_signing_key_path=private_path,
    )


@pytest.fixture
def session(settings: Settings) -> Iterator[Session]:
    cfg = Config(str(REPO_ROOT / "server" / "alembic.ini"))
    cfg.attributes["db_url"] = settings.db_url
    command.upgrade(cfg, "head")
    engine = make_engine(settings.db_url)
    with make_session_factory(engine)() as s:
        yield s
    engine.dispose()


def test_seed_creates_demo_dataset(session: Session, settings: Settings) -> None:
    """D-2: 1 parent demo, 2 child nhóm 6-11, mỗi child có policy v1."""
    result = seed.seed(session, settings, PASSWORD)
    session.commit()

    parent = session.get(Parent, result.parent_id)
    assert parent is not None and parent.email.endswith(".example")
    assert argon2.verify(PASSWORD, parent.password_hash)
    assert parent.password_hash.startswith("$argon2id$")
    children = session.scalars(select(Child).where(Child.parent_id == parent.id)).all()
    assert len(children) == 2
    assert {c.age_band for c in children} == {"6-11"}
    for child in children:
        assert [p.version for p in child.policies] == [1]


def test_child_nickname_is_encrypted(session: Session, settings: Settings) -> None:
    """F5-5: biệt danh trẻ lưu mã hóa AES-GCM, không ở dạng rõ."""
    seed.seed(session, settings, PASSWORD)
    cipher = FieldCipher.from_settings(settings)
    names = set()
    for child in session.scalars(select(Child)):
        assert b"Bin" not in child.nickname_enc and len(child.nickname_enc) >= 1 + 12 + 16
        names.add(cipher.decrypt(child.nickname_enc, NICKNAME))
    assert names == {"Bin", "Na"}


def test_policy_signature_verifies_over_canonical_json(
    session: Session, settings: Settings
) -> None:
    """D-003/F4-3: chữ ký Ed25519 hợp lệ trên canonical JSON; sửa body → sai chữ ký."""
    seed.seed(session, settings, PASSWORD)
    public = policy_verify_key_b64(settings)
    assert public is not None
    policy = session.scalars(select(Policy)).first()
    assert policy is not None
    document = signed_document(policy)
    assert document["set_by"] == seed.DEMO_DISPLAY_NAME
    assert document["policy_id"] == policy.id and document["version"] == 1
    assert verify_document(public, document)

    document["body"]["quota"]["weekday_min"] = 999
    assert not verify_document(public, document)


def test_default_policy_6_11_is_well_formed() -> None:
    """F2-4: policy mặc định 6-11 có quota, lịch 7x48 slot, chặn nhóm không phù hợp."""
    body = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    assert len(body["schedule"]) == 7
    assert all(len(day) == 48 and set(day) <= {"0", "1"} for day in body["schedule"])
    assert "age_inappropriate" in body["categories_blocked"]
    assert body["quota"]["weekday_min"] > 0


def test_enroll_code_is_hashed_one_time_and_audited(session: Session, settings: Settings) -> None:
    """P-1: mã 8 ký tự không nhầm lẫn, hạn 10', chỉ lưu băm, ghi audit đồng ý."""
    result = seed.seed(session, settings, PASSWORD)
    code = result.enroll_code
    assert len(code) == 8 and not set(code) & set("0O1I")
    row = session.scalars(select(EnrollCode)).one()
    assert row.code_hash != code and code not in row.code_hash
    assert settings.hmac_secret is not None
    hmac_key = decode_b64_key(settings.hmac_secret.get_secret_value())
    assert row.code_hash == keyed_hash(hmac_key, code)
    assert row.used_at is None
    ttl = row.expires_at - row.created_at
    assert abs(ttl.total_seconds() - 600) < 5
    consent = session.scalars(select(AuditLog).where(AuditLog.action == "enroll_code.create"))
    assert consent.one().child_id == result.enroll_child_id


def test_seed_is_idempotent(session: Session, settings: Settings) -> None:
    """D-2: chạy seed lần hai không nhân đôi parent/child/policy, chỉ cấp mã ghép mới."""
    first = seed.seed(session, settings, PASSWORD)
    session.commit()
    second = seed.seed(session, settings, "another-password-456")
    session.commit()
    assert second.parent_id == first.parent_id and not second.created_parent
    assert second.child_ids == first.child_ids
    assert session.scalar(select(func.count()).select_from(Parent)) == 1
    assert session.scalar(select(func.count()).select_from(Child)) == 2
    assert session.scalar(select(func.count()).select_from(Policy)) == 2
    assert session.scalar(select(func.count()).select_from(EnrollCode)) == 2


def test_seed_refuses_without_secrets_or_in_production(
    session: Session, settings: Settings
) -> None:
    """F5-5: không có khóa thì báo chạy gen_secrets; không seed ở production; mật khẩu ≥10."""
    no_keys = settings.model_copy(update={"aes_key": None})
    with pytest.raises(RuntimeError, match="gen_secrets"):
        seed.seed(session, no_keys, PASSWORD)
    prod = settings.model_copy(update={"env": "production"})
    with pytest.raises(RuntimeError, match="production"):
        seed.seed(session, prod, PASSWORD)
    with pytest.raises(ValueError):
        seed.seed(session, settings, "short")


def test_seed_loads_category_table_once(session: Session, settings: Settings) -> None:
    """F2-4: seed nạp bảng phân loại ≥200 mục; chạy lại không thêm trùng."""
    from app.db.models import Category

    first = seed.seed(session, settings, PASSWORD)
    assert first.categories_added >= 200
    second = seed.seed(session, settings, PASSWORD)
    assert second.categories_added == 0
    assert session.scalar(select(func.count()).select_from(Category)) == first.categories_added
