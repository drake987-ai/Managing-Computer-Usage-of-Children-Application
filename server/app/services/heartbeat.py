"""Heartbeat handling (P-2, M6, F1-5, D-005).

Clock tampering is recorded in the audit log (``device.clock_tamper``), never as an event,
so the F3-1 event schema stays exactly as specified (D-005). Two sources:

* ``agent``  — the agent compared wall clock against its monotonic clock and reports it;
* ``server`` — the server compares the agent's wall clock with its own (M6).

A device whose clock stays wrong would otherwise add one audit row per minute, so a new
row is written only when the offset changed noticeably or the last one is old.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import AuditLog, Device
from app.services.audit import record_audit
from app.services.commands import ack as ack_commands
from app.services.commands import pending as pending_commands
from app.services.policy import latest_policy

CLOCK_SKEW_WARN_SEC = 300  # M6 threshold: 5 minutes between agent and server clocks
TAMPER_DEDUP_WINDOW = timedelta(minutes=30)
TAMPER_DEDUP_DELTA_SEC = 60
TRAY_MISSING_DEDUP = timedelta(minutes=30)
MAX_COMMANDS_PER_BEAT = 50


@dataclass(frozen=True)
class BeatResult:
    server_time: datetime
    latest_policy_version: int
    commands: list[dict[str, Any]]
    clock_tamper_logged: bool


def _recent_tamper(db: Session, device_id: str, now: datetime) -> list[AuditLog]:
    return list(
        db.scalars(
            select(AuditLog)
            .where(
                AuditLog.action == "device.clock_tamper",
                AuditLog.target_id == device_id,
                AuditLog.ts >= now - TAMPER_DEDUP_WINDOW,
            )
            .order_by(AuditLog.id.desc())
            .limit(20)
        )
    )


def _log_clock_tamper(
    db: Session, device: Device, *, source: str, delta_sec: float, ip: str | None, now: datetime
) -> bool:
    delta = round(delta_sec)
    for row in _recent_tamper(db, device.id, now):
        previous = json.loads(row.new_json or "{}")
        if previous.get("source") != source:
            continue
        if abs(int(previous.get("delta_sec", 0)) - delta) < TAMPER_DEDUP_DELTA_SEC:
            return False  # same offset already on record
        break  # the offset changed: record the new one
    record_audit(
        db,
        actor_type="device",
        actor_id=device.id,
        ip=ip,
        action="device.clock_tamper",
        target_type="device",
        target_id=device.id,
        child_id=device.child_id,
        new={"source": source, "delta_sec": delta},
    )
    return True


def _log_tray_missing(db: Session, device: Device, ip: str | None, now: datetime) -> None:
    """F5-9: the agent stopped controlling because its tray icon is gone — the parent (and the
    child, NT5) see it in the audit log, at most once per 30 minutes per device."""
    recent = db.scalar(
        select(AuditLog.id).where(
            AuditLog.action == "device.tray_missing",
            AuditLog.target_id == device.id,
            AuditLog.ts >= now - TRAY_MISSING_DEDUP,
        )
    )
    if recent is not None:
        return
    record_audit(
        db,
        actor_type="device",
        actor_id=device.id,
        ip=ip,
        action="device.tray_missing",
        target_type="device",
        target_id=device.id,
        child_id=device.child_id,
    )


def process_heartbeat(
    db: Session,
    device: Device,
    *,
    policy_version: int,
    client_wall_time: float,
    agent_tamper_detected: bool,
    agent_tamper_delta_sec: float,
    acked_command_ids: list[int],
    ip: str | None = None,
    now: datetime | None = None,
    state: str | None = None,
) -> BeatResult:
    """Record the beat, log clock tampering, ack and hand out pending commands.

    Commands are re-sent on every beat until acked (fallback for the WebSocket, P-3).
    Commits nothing.
    """
    now = now or utcnow()
    device.last_seen_at = now
    device.last_policy_version = policy_version

    logged = False
    if agent_tamper_detected:
        logged |= _log_clock_tamper(
            db, device, source="agent", delta_sec=agent_tamper_delta_sec, ip=ip, now=now
        )
    skew = client_wall_time - now.timestamp()
    if abs(skew) > CLOCK_SKEW_WARN_SEC:
        logged |= _log_clock_tamper(db, device, source="server", delta_sec=skew, ip=ip, now=now)

    if state == "no_tray":
        _log_tray_missing(db, device, ip, now)

    ack_commands(db, device.id, acked_command_ids, now)
    commands = pending_commands(db, device.id, MAX_COMMANDS_PER_BEAT, now)
    policy = latest_policy(db, device.child_id)
    db.flush()
    return BeatResult(
        server_time=now,
        latest_policy_version=policy.version if policy is not None else 0,
        commands=commands,
        clock_tamper_logged=logged,
    )
