"""Seed a demo dataset for the lab and the grading demo (D-2).

Creates (idempotent: re-running reuses existing rows):
  * 1 parent demo account ``me.lan@demo.example`` (display name "Mẹ Lan");
  * 2 children ("Bin", "Na"), age band 6-11, nickname encrypted with AES-GCM (F5-5);
  * policy v1 for each child from ``app/data/default_policy_6_11.json``, signed with
    Ed25519 over canonical JSON (D-003, PROTOCOL "Chính sách");
  * a fresh one-time enrollment code (8 chars, 10 min, stored hashed — P-1) for each run;
  * the domain category table from ``app/data/categories.csv`` (F2-4; only missing rows).

Run after ``gen_secrets.py`` and ``alembic upgrade head``:
  ``python server/scripts/seed.py [--password ...]``

No secret is hardcoded (F5-5): the demo password comes from ``--password``,
``OGK_SEED_PASSWORD`` or is generated randomly and printed once. Refuses to run when
``OGK_ENV=production``.

Password hashing comes from ``app.core.security`` (P1-T1), field encryption and keyed
hashes from ``app.core.crypto`` (P1-T10), enrollment codes from ``app.core.device_tokens``
(P1-T5), signed policies from ``app.services.policy`` (P1-T6).
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:  # allow `python server/scripts/seed.py`
    sys.path.insert(0, str(SERVER_DIR))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.core.crypto import NICKNAME, FieldCipher, keyed_hash  # noqa: E402
from app.core.device_tokens import ENROLL_TTL, new_enroll_code  # noqa: E402
from app.core.security import MIN_PASSWORD_LEN, hash_password  # noqa: E402
from app.core.signing import signing_key_from_settings  # noqa: E402
from app.db.base import utcnow  # noqa: E402
from app.db.models import AuditLog, Child, EnrollCode, Parent  # noqa: E402
from app.db.session import make_engine, make_session_factory  # noqa: E402
from app.services.categories import sync_categories  # noqa: E402
from app.services.policy import (  # noqa: E402
    create_policy,
    default_policy_body,
    iso_utc,
)

DEMO_EMAIL = "me.lan@demo.example"
DEMO_DISPLAY_NAME = "Mẹ Lan"
DEMO_CHILDREN: tuple[tuple[str, str], ...] = (("Bin", "6-11"), ("Na", "6-11"))


# --- seeding --------------------------------------------------------------------------


@dataclass
class SeedResult:
    parent_id: int
    child_ids: list[int]
    enroll_code: str
    enroll_child_id: int
    enroll_expires_at: datetime
    created_parent: bool
    categories_added: int = 0


def _require(settings: Settings) -> tuple[bytes, bytes, Ed25519PrivateKey]:
    if settings.env == "production":
        raise RuntimeError("Không chạy seed khi OGK_ENV=production")
    missing = [
        f"OGK_{n.upper()}"
        for n in ("aes_key", "hmac_secret", "policy_signing_key_path")
        if getattr(settings, n) is None
    ]
    if missing:
        raise RuntimeError(
            f"Thiếu {', '.join(missing)} — chạy server/scripts/gen_secrets.py trước khi seed"
        )
    assert settings.hmac_secret is not None and settings.policy_signing_key_path is not None
    return (
        settings.aes_key_bytes,
        settings.hmac_key_bytes,
        signing_key_from_settings(settings),
    )


def seed(session: Session, settings: Settings, password: str) -> SeedResult:
    """Insert the demo dataset (idempotent). Caller commits."""
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Mật khẩu demo phải dài ít nhất {MIN_PASSWORD_LEN} ký tự")
    aes_key, hmac_key, signing_key = _require(settings)
    cipher = FieldCipher(aes_key)
    body = default_policy_body()

    parent = session.scalar(select(Parent).where(Parent.email == DEMO_EMAIL))
    created_parent = parent is None
    if parent is None:
        parent = Parent(
            email=DEMO_EMAIL,
            password_hash=hash_password(password),
            display_name=DEMO_DISPLAY_NAME,
        )
        session.add(parent)
        session.flush()
        session.add(
            AuditLog(
                actor_type="system",
                action="seed.parent_create",
                target_type="parent",
                target_id=str(parent.id),
            )
        )

    existing = {cipher.decrypt(c.nickname_enc, NICKNAME): c for c in parent.children}
    children: list[Child] = []
    for nickname, age_band in DEMO_CHILDREN:
        child = existing.get(nickname)
        if child is None:
            child = Child(
                parent_id=parent.id,
                nickname_enc=cipher.encrypt(nickname, NICKNAME),
                age_band=age_band,
            )
            session.add(child)
            session.flush()
            session.add(
                AuditLog(
                    actor_type="system",
                    action="seed.child_create",
                    target_type="child",
                    target_id=str(child.id),
                    child_id=child.id,
                )
            )
        if not child.policies:
            create_policy(session, signing_key, child=child, body=body, parent=parent)
        children.append(child)

    # A fresh one-time code each run (codes expire after 10 minutes).
    code = new_enroll_code()
    expires_at = utcnow() + ENROLL_TTL
    target = children[0]
    session.add(
        EnrollCode(
            code_hash=keyed_hash(hmac_key, code),
            parent_id=parent.id,
            child_id=target.id,
            expires_at=expires_at,
        )
    )
    # P-1: creating an enroll code is the parent's recorded consent.
    session.add(
        AuditLog(
            actor_type="parent",
            actor_id=str(parent.id),
            action="enroll_code.create",
            target_type="child",
            target_id=str(target.id),
            child_id=target.id,
        )
    )
    categories_added = sync_categories(session)
    session.flush()
    return SeedResult(
        parent_id=parent.id,
        child_ids=[c.id for c in children],
        enroll_code=code,
        enroll_child_id=target.id,
        enroll_expires_at=expires_at,
        created_parent=created_parent,
        categories_added=categories_added,
    )


def _utf8_console() -> None:
    """Vietnamese output must not crash on a cp1252 Windows console or pipe."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    parser = argparse.ArgumentParser(description="Tạo dữ liệu demo (D-2)")
    parser.add_argument("--password", help="mật khẩu demo (≥10 ký tự); mặc định: ngẫu nhiên")
    parser.add_argument("--db-url", help="ghi đè OGK_DB_URL")
    args = parser.parse_args(argv)

    settings = Settings()
    password = args.password or os.environ.get("OGK_SEED_PASSWORD") or secrets.token_urlsafe(12)
    engine = make_engine(args.db_url or settings.db_url)
    try:
        factory = make_session_factory(engine)
        with factory() as session:
            try:
                result = seed(session, settings, password)
            except (RuntimeError, ValueError) as exc:
                print(f"Lỗi: {exc}", file=sys.stderr)
                return 1
            session.commit()
    finally:
        engine.dispose()

    print(f"Phụ huynh demo: {DEMO_EMAIL}")
    if result.created_parent:
        print(f"Mật khẩu: {password}")
    else:
        print("Mật khẩu: (giữ nguyên như lần seed đầu)")
    print(f"Trẻ (nhóm 6-11): id {result.child_ids} — Bin, Na — policy v1 đã ký")
    print(
        f"Mã ghép cho child {result.enroll_child_id}: {result.enroll_code} "
        f"(hết hạn {iso_utc(result.enroll_expires_at)}, dùng 1 lần)"
    )
    print(f"Bảng phân loại tên miền: thêm {result.categories_added} mục")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
