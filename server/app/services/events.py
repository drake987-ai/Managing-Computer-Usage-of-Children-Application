"""Event ingestion (F3-1, P-4, NT2).

Stored fields are exactly F3-1 (ts, device_id, child_id, type, subject, duration_sec,
policy_id) plus the technical idempotency key. ``device_id``/``child_id`` come from the
access token; the client never chooses them.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import Device, Event, Policy

MAX_BATCH = 500


@dataclass(frozen=True)
class IncomingEvent:
    idempotency_key: str
    ts: float
    type: str
    subject: str  # already validated and reduced (app name or registrable domain)
    duration_sec: int
    policy_id: int | None


@dataclass(frozen=True)
class IngestResult:
    accepted: int
    duplicates: int
    expired: int


def ingest_events(
    db: Session,
    device: Device,
    events: list[IncomingEvent],
    *,
    retention_days: int,
    now: datetime | None = None,
) -> IngestResult:
    """Insert new events, skip already-seen idempotency keys. Commits (needed for the
    race-safe retry). Re-sending an old batch inserts nothing (P-4)."""
    now = now or utcnow()
    oldest = now - timedelta(days=retention_days)

    seen: set[str] = set()
    unique: list[IncomingEvent] = []
    duplicates = 0
    for ev in events:  # duplicates inside the same batch
        if ev.idempotency_key in seen:
            duplicates += 1
            continue
        seen.add(ev.idempotency_key)
        unique.append(ev)

    for attempt in range(2):
        existing = set(
            db.scalars(
                select(Event.idempotency_key).where(
                    Event.device_id == device.id, Event.idempotency_key.in_(seen)
                )
            )
        )
        own_policies = set(db.scalars(select(Policy.id).where(Policy.child_id == device.child_id)))
        accepted = expired = 0
        for ev in unique:
            if ev.idempotency_key in existing:
                continue
            ts = datetime.fromtimestamp(ev.ts, tz=UTC)
            if ts < oldest:
                expired += 1  # past retention (F3-4): would be purged right away
                continue
            db.add(
                Event(
                    ts=ts,
                    device_id=device.id,
                    child_id=device.child_id,
                    type=ev.type,
                    subject=ev.subject,
                    duration_sec=ev.duration_sec,
                    # Only a policy of this child may be referenced.
                    policy_id=ev.policy_id if ev.policy_id in own_policies else None,
                    idempotency_key=ev.idempotency_key,
                )
            )
            accepted += 1
        device.last_seen_at = now
        try:
            db.commit()
        except IntegrityError:
            # A concurrent upload of the same batch won the race: recount once.
            db.rollback()
            if attempt == 1:
                raise
            continue
        return IngestResult(
            accepted=accepted,
            duplicates=duplicates + len(existing),
            expired=expired,
        )
    raise AssertionError("unreachable")  # pragma: no cover
