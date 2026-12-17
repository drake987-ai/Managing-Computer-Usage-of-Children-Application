"""Device enrollment and token lifecycle (P-1, F5-4, F5-5).

Creating an enrollment code is the parent's recorded consent (Nghị định 13/2023, LO5):
it is audited as ``enroll_code.create``; using it is audited as ``device.enroll`` with a
reference to the consenting parent.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.crypto import keyed_hash, keyed_hash_matches
from app.core.device_tokens import (
    ENROLL_TTL,
    AccessClaims,
    TokenError,
    issue_access_token,
    new_enroll_code,
    new_refresh_token,
    normalize_enroll_code,
    verify_access_token,
)
from app.db.base import utcnow
from app.db.models import Child, Device, EnrollCode, Policy, TokenRevocation
from app.services.audit import record_audit

_CODE_ATTEMPTS = 5


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    access_claims: AccessClaims
    refresh_token: str


@dataclass(frozen=True)
class Enrollment:
    device: Device
    tokens: TokenPair
    policy_version: int


def create_enroll_code(
    db: Session,
    hmac_key: bytes,
    *,
    parent_id: int,
    child: Child,
    ip: str | None = None,
    now: datetime | None = None,
) -> tuple[str, datetime]:
    """New one-time code for ``child``; earlier unused codes of that child stop working.

    Caller must have checked ownership (scoping). Commits nothing.
    """
    now = now or utcnow()
    db.execute(
        delete(EnrollCode).where(EnrollCode.child_id == child.id, EnrollCode.used_at.is_(None))
    )
    expires_at = now + ENROLL_TTL
    for _ in range(_CODE_ATTEMPTS):  # 32^8 codes: a clash with an old digest is ~impossible
        code = new_enroll_code()
        digest = keyed_hash(hmac_key, code)
        if db.get(EnrollCode, digest) is None:
            break
    else:  # pragma: no cover
        raise RuntimeError("Không tạo được mã ghép đôi mới")
    db.add(
        EnrollCode(
            code_hash=digest,
            parent_id=parent_id,
            child_id=child.id,
            expires_at=expires_at,
            created_at=now,
        )
    )
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent_id,
        ip=ip,
        action="enroll_code.create",  # = parent's consent (P-1, NĐ 13/2023)
        target_type="child",
        target_id=child.id,
        child_id=child.id,
        new={"expires_at": expires_at.isoformat()},
    )
    db.flush()
    return code, expires_at


def _issue_pair(db: Session, hmac_key: bytes, device: Device, now: datetime) -> TokenPair:
    access, claims = issue_access_token(hmac_key, device.id, device.child_id, now)
    refresh = new_refresh_token()
    device.refresh_hash = keyed_hash(hmac_key, refresh)
    return TokenPair(access_token=access, access_claims=claims, refresh_token=refresh)


def latest_policy_version(db: Session, child_id: int) -> int:
    return db.scalar(select(func.max(Policy.version)).where(Policy.child_id == child_id)) or 0


def enroll_device(
    db: Session,
    hmac_key: bytes,
    *,
    raw_code: str,
    fingerprint: str,
    ip: str | None = None,
    now: datetime | None = None,
) -> Enrollment:
    """Redeem a code: create the device and its first token pair. Commits nothing.

    Unknown, expired and already-used codes all raise the same ``invalid_code`` error so
    the endpoint does not tell an attacker which codes exist.
    """
    now = now or utcnow()
    invalid = TokenError("invalid_code", "Mã ghép đôi không đúng hoặc đã hết hạn.")
    code = normalize_enroll_code(raw_code)
    if code is None:
        raise invalid
    digest = keyed_hash(hmac_key, code)
    # Single use, race-free: only one request can flip used_at from NULL.
    claimed = db.execute(
        update(EnrollCode)
        .where(
            EnrollCode.code_hash == digest,
            EnrollCode.used_at.is_(None),
            EnrollCode.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        raise invalid
    row = db.get(EnrollCode, digest)
    child = db.get(Child, row.child_id) if row is not None else None
    if row is None or child is None:  # pragma: no cover - cascade removes codes with child
        raise invalid

    fingerprint_hash = keyed_hash(hmac_key, fingerprint)
    # Re-installing on the same machine replaces the old device of this child.
    replaced = list(
        db.scalars(
            select(Device).where(
                Device.child_id == child.id,
                Device.fingerprint_hash == fingerprint_hash,
                Device.revoked_at.is_(None),
            )
        )
    )
    for old in replaced:
        old.revoked_at = now
        old.refresh_hash = None
        record_audit(
            db,
            actor_type="system",
            actor_id=None,
            ip=ip,
            action="device.replace",
            target_type="device",
            target_id=old.id,
            child_id=child.id,
            new={"revoked": True},
        )

    count = db.scalar(select(func.count()).where(Device.child_id == child.id)) or 0
    device = Device(
        child_id=child.id,
        label=f"Máy tính {count + 1}",
        fingerprint_hash=fingerprint_hash,
        last_seen_at=now,
        created_at=now,
    )
    db.add(device)
    db.flush()
    tokens = _issue_pair(db, hmac_key, device, now)
    record_audit(
        db,
        actor_type="device",
        actor_id=device.id,
        ip=ip,
        action="device.enroll",
        target_type="device",
        target_id=device.id,
        child_id=child.id,
        new={"consent_by_parent": row.parent_id, "label": device.label},
    )
    db.flush()
    return Enrollment(
        device=device, tokens=tokens, policy_version=latest_policy_version(db, child.id)
    )


def refresh_tokens(
    db: Session,
    hmac_key: bytes,
    *,
    device_id: str,
    refresh_token: str,
    previous_access: AccessClaims | None = None,
    now: datetime | None = None,
) -> TokenPair:
    """Rotate: the presented refresh token is consumed and a new pair is issued.

    ``previous_access`` (the still-signed access token the agent sends along, if any) goes
    to the revocation list so it cannot be used after the rotation. Commits nothing.
    """
    now = now or utcnow()
    device = db.get(Device, device_id)
    if device is None:
        raise TokenError("invalid_refresh", "Refresh token không hợp lệ.")
    if device.revoked_at is not None:
        raise TokenError("device_revoked", "Thiết bị đã bị phụ huynh gỡ khỏi gia đình.")
    current = device.refresh_hash
    if current is None or not keyed_hash_matches(hmac_key, refresh_token, current):
        raise TokenError("invalid_refresh", "Refresh token không hợp lệ.")
    access, claims = issue_access_token(hmac_key, device.id, device.child_id, now)
    new_refresh = new_refresh_token()
    # Compare-and-swap: two concurrent refreshes with the same token cannot both win.
    swapped = db.execute(
        update(Device)
        .where(Device.id == device.id, Device.refresh_hash == current)
        .values(refresh_hash=keyed_hash(hmac_key, new_refresh), last_seen_at=now)
        .execution_options(synchronize_session=False)
    )
    if swapped.rowcount != 1:
        raise TokenError("invalid_refresh", "Refresh token không hợp lệ.")
    if previous_access is not None and previous_access.device_id == device.id:
        revoke_access(db, previous_access)
    db.flush()
    db.expire(device)
    return TokenPair(access_token=access, access_claims=claims, refresh_token=new_refresh)


def revoke_access(db: Session, claims: AccessClaims) -> None:
    """Put one access token on the revocation list (idempotent)."""
    if db.get(TokenRevocation, claims.jti) is None:
        db.add(TokenRevocation(jti=claims.jti, device_id=claims.device_id))


def authenticate_device(
    db: Session, hmac_key: bytes, token: str, now: datetime | None = None
) -> tuple[Device, AccessClaims]:
    """Verify an access token and that its device is still part of the family (F5-4)."""
    claims = verify_access_token(hmac_key, token, now)
    if db.get(TokenRevocation, claims.jti) is not None:
        raise TokenError("token_revoked", "Token đã bị thu hồi.")
    device = db.get(Device, claims.device_id)
    if device is None or device.child_id != claims.child_id:
        raise TokenError("invalid_token", "Token không hợp lệ.")
    if device.revoked_at is not None:
        raise TokenError("device_revoked", "Thiết bị đã bị phụ huynh gỡ khỏi gia đình.")
    return device, claims
