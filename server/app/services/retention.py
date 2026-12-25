"""Data retention and the "delete all my child's data" button (F3-4, NT2).

* ``apply_retention`` — daily job (started in the app lifespan): deletes what
  ``docs/PRIVACY.md`` says lives 90 days (``OGK_RETENTION_DAYS``): events, child requests,
  commands, audit entries, old enrollment codes; plus security rows whose purpose has
  ended (revocations of tokens that have expired anyway, dead dashboard sessions).
* ``purge_child_data`` — the parent's button: deletes the child's activity data on the
  server now and queues ``purge_data`` for every active device so the agent clears its
  queue/counters/cache too. The audit entry keeps only counts, never the deleted data.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, or_
from sqlalchemy.orm import Session

from app.core.device_tokens import ACCESS_TTL
from app.db.base import utcnow
from app.db.models import (
    AuditLog,
    Child,
    ChildRequest,
    ChildViewLink,
    Command,
    EnrollCode,
    Event,
    TokenRevocation,
    WebSession,
)
from app.services.audit import record_audit
from app.services.commands import active_devices, enqueue

log = logging.getLogger(__name__)

RETENTION_INTERVAL = timedelta(hours=24)


def _count(result: object) -> int:
    return int(getattr(result, "rowcount", 0) or 0)


def apply_retention(
    db: Session, retention_days: int, now: datetime | None = None
) -> dict[str, int]:
    """Delete rows past their retention period. Returns counts per table. Commits nothing."""
    now = now or utcnow()
    cutoff = now - timedelta(days=retention_days)
    counts = {
        "event": _count(db.execute(delete(Event).where(Event.ts < cutoff))),
        "child_request": _count(
            db.execute(delete(ChildRequest).where(ChildRequest.created_at < cutoff))
        ),
        "command": _count(db.execute(delete(Command).where(Command.created_at < cutoff))),
        "audit_log": _count(db.execute(delete(AuditLog).where(AuditLog.ts < cutoff))),
        "enroll_code": _count(db.execute(delete(EnrollCode).where(EnrollCode.created_at < cutoff))),
        # A revoked access token is useless once expired: the revocation row has done its job.
        "token_revocation": _count(
            db.execute(delete(TokenRevocation).where(TokenRevocation.revoked_at < now - ACCESS_TTL))
        ),
        # A one-time child-view link is useless once expired (5 min, D-009).
        "child_view_link": _count(
            db.execute(delete(ChildViewLink).where(ChildViewLink.expires_at < now))
        ),
        "web_session": _count(
            db.execute(
                delete(WebSession).where(
                    or_(WebSession.expires_at < now, WebSession.revoked_at.is_not(None))
                )
            )
        ),
    }
    return counts


@dataclass(frozen=True)
class PurgeResult:
    events: int
    requests: int
    command_ids: list[int]


def purge_child_data(
    db: Session,
    child: Child,
    *,
    parent_id: int,
    ip: str | None,
    now: datetime | None = None,
) -> PurgeResult:
    """F3-4: delete the child's events and requests now; tell every device to clear its
    local copy. Caller checks ownership + re-entered password, commits, then notifies."""
    now = now or utcnow()
    events = _count(db.execute(delete(Event).where(Event.child_id == child.id)))
    requests = _count(db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id)))
    cmds = [enqueue(db, d.id, "purge_data", {}, now) for d in active_devices(db, child.id)]
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent_id,
        ip=ip,
        action="child.purge",
        target_type="child",
        target_id=child.id,
        child_id=child.id,
        new={"events": events, "requests": requests, "devices": len(cmds)},  # counts only
    )
    db.flush()
    return PurgeResult(events=events, requests=requests, command_ids=[c.id for c in cmds])


async def retention_loop(
    session_factory: Callable[[], Session],
    retention_days: int,
    interval: timedelta = RETENTION_INTERVAL,
) -> None:
    """Run ``apply_retention`` at startup, then every ``interval``, until cancelled."""
    while True:
        try:
            counts = await asyncio.to_thread(_run_once, session_factory, retention_days)
            if any(counts.values()):
                log.info("retention: deleted %s", counts)
        except Exception:  # keep the server up; try again next round
            log.exception("retention job failed")
        await asyncio.sleep(interval.total_seconds())


def _run_once(session_factory: Callable[[], Session], retention_days: int) -> dict[str, int]:
    with session_factory() as db:
        counts = apply_retention(db, retention_days)
        db.commit()
        return counts


async def stop(task: asyncio.Task[None]) -> None:
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
