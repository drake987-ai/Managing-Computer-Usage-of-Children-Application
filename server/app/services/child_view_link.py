"""One-time child-view links opened from the tray's "Xem cả tuần" button (D-009, NT5, F3-3).

The child has no account. The service asks the server for a link with its device token; the
server keeps only the SHA-256 of the random token, and the link works **once** within 5 minutes.
Redeeming it gives a read-only ``child_view`` web session for that device's child — the same
session the parent's "Chế độ Trẻ xem" button creates.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.websession import create_web_session
from app.db.base import utcnow
from app.db.models import ChildViewLink, Device, WebSession
from app.services.audit import record_audit

LINK_TTL = timedelta(minutes=5)
LINK_PATH_PREFIX = "/cv/"
MAX_TOKEN_LEN = 128


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def create_link(db: Session, device: Device, now: datetime | None = None) -> tuple[str, datetime]:
    """New link for ``device``'s child; the device's earlier unused links stop working.

    Returns the raw token (never stored) and its expiry. Commits nothing.
    """
    now = now or utcnow()
    db.execute(
        delete(ChildViewLink).where(
            ChildViewLink.device_id == device.id, ChildViewLink.used_at.is_(None)
        )
    )
    raw = secrets.token_urlsafe(32)
    expires_at = now + LINK_TTL
    db.add(
        ChildViewLink(
            token_hash=_hash(raw),
            device_id=device.id,
            child_id=device.child_id,
            expires_at=expires_at,
            created_at=now,
        )
    )
    db.flush()
    return raw, expires_at


def redeem_link(
    db: Session, raw: str, *, ip: str | None = None, now: datetime | None = None
) -> tuple[str, WebSession] | None:
    """Spend a link: returns the new session's raw cookie value and row, or None when the link
    is unknown, expired, already used, or its device was removed. Commits nothing."""
    if not raw or len(raw) > MAX_TOKEN_LEN:
        return None
    now = now or utcnow()
    link = db.get(ChildViewLink, _hash(raw))
    if link is None or link.used_at is not None or link.expires_at <= now:
        return None
    device = db.get(Device, link.device_id)
    if device is None or device.revoked_at is not None or device.child_id != link.child_id:
        return None
    link.used_at = now
    raw_session, row = create_web_session(db, "child_view", child_id=link.child_id, now=now)
    record_audit(
        db,
        actor_type="device",
        actor_id=device.id,
        ip=ip,
        action="child_view.open",
        target_type="child",
        target_id=link.child_id,
        child_id=link.child_id,
    )
    return raw_session, row
