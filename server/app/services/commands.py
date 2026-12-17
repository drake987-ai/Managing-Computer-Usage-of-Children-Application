"""Command bus (P-3, F4-2): store commands, wake the device's WebSocket, track acks.

A command is a ``command`` row first: the WebSocket only *speeds up* delivery. Unacked
commands are re-sent on every heartbeat and on every WebSocket (re)connect, so nothing
is lost when the push fails; the agent applies them idempotently by ``id``.

``CommandBus`` is in-process (one lab server): routes commit the row, then call
``notify(device_id)``; each open WebSocket of that device wakes up, reads the pending
rows and sends them. ``notify``/``disconnect`` are safe to call from worker threads.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import Command, Device

WAKE = "wake"
CLOSE = "close"


@dataclass(eq=False)
class Subscription:
    device_id: str
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[str] = field(default_factory=asyncio.Queue)

    def push(self, signal: str) -> None:
        self.loop.call_soon_threadsafe(self.queue.put_nowait, signal)


class CommandBus:
    def __init__(self) -> None:
        self._subs: dict[str, set[Subscription]] = defaultdict(set)

    def subscribe(self, device_id: str) -> Subscription:
        """Call from the WebSocket's event loop."""
        sub = Subscription(device_id, asyncio.get_running_loop())
        self._subs[device_id].add(sub)
        return sub

    def unsubscribe(self, sub: Subscription) -> None:
        subs = self._subs.get(sub.device_id)
        if subs is not None:
            subs.discard(sub)
            if not subs:
                self._subs.pop(sub.device_id, None)

    def connected(self, device_id: str) -> int:
        return len(self._subs.get(device_id, ()))

    def _send(self, device_id: str, signal: str) -> None:
        for sub in list(self._subs.get(device_id, ())):
            try:
                sub.push(signal)
            except RuntimeError:  # its loop is closed: the socket is gone
                self.unsubscribe(sub)

    def notify(self, device_id: str) -> None:
        """New command(s) committed for this device: wake its sockets."""
        self._send(device_id, WAKE)

    def disconnect(self, device_id: str) -> None:
        """The device was removed: close its sockets (code 4401)."""
        self._send(device_id, CLOSE)


# --- storage --------------------------------------------------------------------------


def enqueue(
    db: Session, device_id: str, type_: str, args: dict[str, Any], now: datetime | None = None
) -> Command:
    cmd = Command(
        device_id=device_id,
        type=type_,
        args_json=json.dumps(args, ensure_ascii=False, sort_keys=True),
        created_at=now or utcnow(),
    )
    db.add(cmd)
    db.flush()
    return cmd


def active_devices(db: Session, child_id: int) -> list[Device]:
    return list(
        db.scalars(
            select(Device)
            .where(Device.child_id == child_id, Device.revoked_at.is_(None))
            .order_by(Device.id)
        )
    )


def pending(
    db: Session, device_id: str, limit: int, now: datetime | None = None
) -> list[dict[str, Any]]:
    """Unacked commands of the device, oldest first; marks first delivery. Commits nothing."""
    rows = list(
        db.scalars(
            select(Command)
            .where(Command.device_id == device_id, Command.acked_at.is_(None))
            .order_by(Command.id)
            .limit(limit)
        )
    )
    now = now or utcnow()
    for cmd in rows:
        if cmd.delivered_at is None:
            cmd.delivered_at = now
    db.flush()
    return [wire(c) for c in rows]


def wire(cmd: Command) -> dict[str, Any]:
    return {"id": cmd.id, "type": cmd.type, "args": json.loads(cmd.args_json or "{}")}


def ack(db: Session, device_id: str, ids: list[int], now: datetime | None = None) -> int:
    """Ack commands of *this* device only (a device cannot ack another's). Idempotent."""
    if not ids:
        return 0
    result = db.execute(
        update(Command)
        .where(
            Command.device_id == device_id,
            Command.id.in_(ids),
            Command.acked_at.is_(None),
        )
        .values(acked_at=now or utcnow())
        .execution_options(synchronize_session=False)
    )
    return int(getattr(result, "rowcount", 0) or 0)


def owns_command(db: Session, device_id: str, command_id: int) -> bool:
    cmd = db.get(Command, command_id)
    return cmd is not None and cmd.device_id == device_id
