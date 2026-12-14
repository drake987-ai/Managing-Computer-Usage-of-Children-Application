"""Device lifecycle (F5-4)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import Device


def is_revoked(device: Device) -> bool:
    return device.revoked_at is not None


def revoke_device(db: Session, device: Device, now: datetime | None = None) -> bool:
    """Remove a device from the family: it can no longer refresh or use any token.

    ``refresh_hash`` is cleared so the refresh token is dead immediately; access tokens are
    refused because token verification (P1-T5) checks ``device.revoked_at`` on every call,
    and individual token ids go to ``token_revocation``. The row is kept so that past events
    and audit entries still resolve. Returns False if it was already revoked (idempotent).
    """
    if device.revoked_at is not None:
        return False
    device.revoked_at = now or utcnow()
    device.refresh_hash = None
    db.flush()
    return True
