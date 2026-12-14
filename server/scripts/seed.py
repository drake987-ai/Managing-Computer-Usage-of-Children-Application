"""Seed a demo dataset for the lab and the grading demo (D-2).

Creates (idempotent: re-running reuses existing rows):
  * 1 parent demo account ``me.lan@demo.example`` (display name "Mẹ Lan");
  * 2 children ("Bin", "Na"), age band 6-11, nickname encrypted with AES-GCM (F5-5);
  * policy v1 for each child from ``app/data/default_policy_6_11.json``, signed with
    Ed25519 over canonical JSON (D-003, PROTOCOL "Chính sách");
  * a fresh one-time enrollment code (8 chars, 10 min, stored hashed — P-1) for each run.

Run after ``gen_secrets.py`` and ``alembic upgrade head``:
  ``python server/scripts/seed.py [--password ...]``

No secret is hardcoded (F5-5): the demo password comes from ``--password``,
``OGK_SEED_PASSWORD`` or is generated randomly and printed once. Refuses to run when
``OGK_ENV=production``.

The small crypto helpers below are interim: P1-T1 (``core/security.py``), P1-T5
(enrollment), P1-T6 (policy signing) and P1-T10 (``core/crypto.py``) will provide the
canonical implementations; this script must then switch to them.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:  # allow `python server/scripts/seed.py`
    sys.path.insert(0, str(SERVER_DIR))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from passlib.hash import argon2  # noqa: E402
from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import Settings, decode_b64_key  # noqa: E402
from app.db.base import utcnow  # noqa: E402
from app.db.models import AuditLog, Child, EnrollCode, Parent, Policy  # noqa: E402
from app.db.session import make_engine, make_session_factory  # noqa: E402

DEMO_EMAIL = "me.lan@demo.example"
DEMO_DISPLAY_NAME = "Mẹ Lan"
DEMO_CHILDREN: tuple[tuple[str, str], ...] = (("Bin", "6-11"), ("Na", "6-11"))
DEFAULT_POLICY_PATH = SERVER_DIR / "app" / "data" / "default_policy_6_11.json"

ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I (P-1)
ENROLL_CODE_LEN = 8
ENROLL_TTL = timedelta(minutes=10)
MIN_PASSWORD_LEN = 10  # F5-1


# --- interim helpers (to be replaced by core/* in P1) ---------------------------------


def hash_password(password: str) -> str:
    return argon2.using(type="ID").hash(password)


def encrypt_field(key: bytes, plaintext: str) -> bytes:
    """AES-256-GCM; stored as nonce(12) || ciphertext+tag."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)


def decrypt_field(key: bytes, blob: bytes) -> str:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None).decode("utf-8")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def load_signing_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} không phải khóa riêng Ed25519")
    return key


def new_enroll_code() -> str:
    return "".join(secrets.choice(ENROLL_ALPHABET) for _ in range(ENROLL_CODE_LEN))


def hash_enroll_code(hmac_key: bytes, code: str) -> str:
    return hmac.new(hmac_key, code.encode("ascii"), hashlib.sha256).hexdigest()


def iso_utc(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- seeding --------------------------------------------------------------------------


@dataclass
class SeedResult:
    parent_id: int
    child_ids: list[int]
    enroll_code: str
    enroll_child_id: int
    enroll_expires_at: datetime
    created_parent: bool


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
        decode_b64_key(settings.hmac_secret.get_secret_value()),
        load_signing_key(settings.policy_signing_key_path),
    )


def _create_signed_policy(
    session: Session, child: Child, parent: Parent, body: dict[str, Any], key: Ed25519PrivateKey
) -> Policy:
    now = utcnow()
    policy = Policy(
        child_id=child.id,
        version=1,
        body_json=json.dumps(body, ensure_ascii=False, sort_keys=True),
        signature="",
        created_by=parent.id,
        created_at=now,
    )
    session.add(policy)
    session.flush()  # need policy.id inside the signed document
    document = {
        "policy_id": policy.id,
        "version": policy.version,
        "child_id": child.id,
        "issued_at": iso_utc(now),
        "set_by": parent.display_name,
        "body": body,
    }
    policy.signature = base64.b64encode(key.sign(canonical_json(document))).decode("ascii")
    return policy


def seed(session: Session, settings: Settings, password: str) -> SeedResult:
    """Insert the demo dataset (idempotent). Caller commits."""
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Mật khẩu demo phải dài ít nhất {MIN_PASSWORD_LEN} ký tự")
    aes_key, hmac_key, signing_key = _require(settings)
    body = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))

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

    existing = {decrypt_field(aes_key, c.nickname_enc): c for c in parent.children}
    children: list[Child] = []
    for nickname, age_band in DEMO_CHILDREN:
        child = existing.get(nickname)
        if child is None:
            child = Child(
                parent_id=parent.id,
                nickname_enc=encrypt_field(aes_key, nickname),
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
            policy = _create_signed_policy(session, child, parent, body, signing_key)
            session.add(
                AuditLog(
                    actor_type="system",
                    action="policy.create",
                    target_type="policy",
                    target_id=str(policy.id),
                    child_id=child.id,
                )
            )
        children.append(child)

    # A fresh one-time code each run (codes expire after 10 minutes).
    code = new_enroll_code()
    expires_at = utcnow() + ENROLL_TTL
    target = children[0]
    session.add(
        EnrollCode(
            code_hash=hash_enroll_code(hmac_key, code),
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
    session.flush()
    return SeedResult(
        parent_id=parent.id,
        child_ids=[c.id for c in children],
        enroll_code=code,
        enroll_child_id=target.id,
        enroll_expires_at=expires_at,
        created_parent=created_parent,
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
