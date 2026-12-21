"""Server-side dashboard sessions (F5-2).

* The cookie carries a random 256-bit id; the database keeps only its SHA-256
  (``web_session.id_hash``), so a leaked DB does not yield usable sessions.
* Cookie flags: HttpOnly, Secure, SameSite=Lax, absolute lifetime 12 h.
* Logout sets ``revoked_at``: the session dies on the server, not only in the browser.
* Each session has its own CSRF token (synchronizer pattern, see ``app.core.csrf``).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta

from fastapi import Response
from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import WebSession

SESSION_COOKIE = "ogk_session"
SESSION_TTL = timedelta(hours=12)
CSRF_HEADER = "X-CSRF-Token"
CSRF_FORM_FIELD = "csrf_token"


def hash_session_id(raw_id: str) -> str:
    return hashlib.sha256(raw_id.encode("utf-8")).hexdigest()


def create_web_session(
    db: Session,
    role: str,
    *,
    parent_id: int | None = None,
    child_id: int | None = None,
    now: datetime | None = None,
) -> tuple[str, WebSession]:
    """Create and add a session; return the raw cookie value (never stored) and the row."""
    now = now or utcnow()
    raw_id = secrets.token_urlsafe(32)
    row = WebSession(
        id_hash=hash_session_id(raw_id),
        role=role,
        parent_id=parent_id,
        child_id=child_id,
        csrf_token=secrets.token_urlsafe(32),
        created_at=now,
        expires_at=now + SESSION_TTL,
    )
    db.add(row)
    db.flush()
    return raw_id, row


def load_web_session(
    db: Session, raw_id: str | None, now: datetime | None = None
) -> WebSession | None:
    """Return the live session for a cookie value, or None if unknown/expired/revoked."""
    if not raw_id or len(raw_id) > 128:
        return None
    now = now or utcnow()
    row = db.get(WebSession, hash_session_id(raw_id))
    if row is None or row.revoked_at is not None or row.expires_at <= now:
        return None
    return row


def revoke_web_session(row: WebSession, now: datetime | None = None) -> None:
    row.revoked_at = now or utcnow()


def revoke_all_for_parent(db: Session, parent_id: int, now: datetime | None = None) -> None:
    """E.g. after a password change: kill every live session of that parent."""
    db.execute(
        update(WebSession)
        .where(WebSession.parent_id == parent_id, WebSession.revoked_at.is_(None))
        .values(revoked_at=now or utcnow())
    )


def prune_expired_sessions(
    db: Session, parent_id: int | None = None, now: datetime | None = None
) -> int:
    """Delete expired or already-revoked sessions so ``web_session`` stays compact."""
    now = now or utcnow()
    stmt = delete(WebSession).where(
        or_(WebSession.expires_at <= now, WebSession.revoked_at.is_not(None))
    )
    if parent_id is not None:
        stmt = stmt.where(WebSession.parent_id == parent_id)
    result = db.execute(stmt)
    return int(getattr(result, "rowcount", 0) or 0)


def live_sessions_for_parent(db: Session, parent_id: int) -> list[WebSession]:
    now = utcnow()
    return list(
        db.scalars(
            select(WebSession).where(
                WebSession.parent_id == parent_id,
                WebSession.revoked_at.is_(None),
                WebSession.expires_at > now,
            )
        )
    )


def csrf_matches(row: WebSession, presented: str | None) -> bool:
    if not presented:
        return False
    return hmac.compare_digest(row.csrf_token.encode(), presented.encode())


def set_session_cookie(response: Response, raw_id: str) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        raw_id,
        max_age=int(SESSION_TTL.total_seconds()),
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
