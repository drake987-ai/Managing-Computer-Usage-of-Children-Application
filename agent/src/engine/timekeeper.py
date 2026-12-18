"""Trusted time for the agent: monotonic clock anchored to server time (M6, F1-5).

The system clock is never used directly for quotas, schedules or event timestamps:

* **Anchor.** Every server answer that carries `server_time` (enroll, refresh, heartbeat, WS
  `auth_ok`/`pong`) re-anchors the clock: ``now = server_time + (monotonic() - mono_at)``.
  Moving the Windows clock does not move `monotonic()`, so it cannot grant extra quota.
* **Jump detection.** Each `tick()` compares how far the wall clock moved with how far the
  monotonic clock moved since the previous tick. A gap larger than `jump_threshold_sec`
  (default 120 s) is a manual clock change → reported once in the next heartbeat as
  `clock_tamper {"detected": true, "delta_sec": …}` (the server writes the audit log, D-005).
* **Restart bridge.** `monotonic()` restarts at boot, so a stored anchor is bridged with the wall
  clock: ``wall_now + (server_time - wall_at)``. That guess is bounded below by
  ``server_time + max(0, monotonic() - mono_at)`` — always a valid lower bound on the real time.
  A bridged time below it means the clock was turned back while the agent was stopped → tamper,
  and the lower bound is used, so the day (and its used quota) cannot be replayed. A clock moved
  *forward* while the agent was stopped cannot be told apart from a long shutdown; the first
  heartbeat re-anchors to server time (and the server audits the drift itself, PROTOCOL P-2).
* **Checkpoint.** `checkpoint()` stores the current trusted time as the anchor (call it every
  minute), so the lower bound stays close to the truth during long offline periods.

Trusted time never goes backwards inside one process, except when the server itself says so
(a re-anchor), which is the authoritative correction.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from storage import AgentStore, TimeAnchor

DEFAULT_TZ = "Asia/Ho_Chi_Minh"
DEFAULT_JUMP_THRESHOLD_SEC = 120.0
# Used only when the IANA database is missing (Windows without the `tzdata` wheel). These zones
# have no daylight saving time, so a fixed offset is exact.
_FIXED_ZONES = {
    "Asia/Ho_Chi_Minh": 7,
    "Asia/Saigon": 7,
    "Asia/Bangkok": 7,
    "UTC": 0,
    "Etc/UTC": 0,
}

Clock = Callable[[], float]


@lru_cache(maxsize=16)
def _resolve_zone(name: str) -> tzinfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        hours = _FIXED_ZONES.get(name)
        if hours is None:
            return _resolve_zone(DEFAULT_TZ) if name != DEFAULT_TZ else timezone(timedelta(hours=7))
        return timezone(timedelta(hours=hours), name)


def get_zone(name: str | None) -> tzinfo:
    """Timezone of the policy (`body.timezone`); unknown names fall back to Asia/Ho_Chi_Minh."""
    return _resolve_zone(name or DEFAULT_TZ)


def local_datetime(ts: float, tz: str | None = DEFAULT_TZ) -> datetime:
    """Aware local datetime of an epoch timestamp in the policy timezone."""
    return datetime.fromtimestamp(ts, tz=get_zone(tz))


def day_key(ts: float, tz: str | None = DEFAULT_TZ) -> str:
    """`YYYY-MM-DD` of `ts` in the policy timezone — the key of the daily usage counters."""
    return local_datetime(ts, tz).strftime("%Y-%m-%d")


@dataclass(frozen=True)
class ClockJump:
    """One detected change of the system clock. `delta_sec` > 0: moved forward."""

    delta_sec: float
    at: float  # trusted time when it was noticed
    source: str  # "running" (seen between two ticks) | "restart" (turned back while stopped)


class Timekeeper:
    def __init__(
        self,
        store: AgentStore | None = None,
        *,
        jump_threshold_sec: float = DEFAULT_JUMP_THRESHOLD_SEC,
        monotonic: Clock = time.monotonic,
        wall: Clock = time.time,
    ) -> None:
        if jump_threshold_sec <= 0:
            raise ValueError("jump_threshold_sec must be positive")
        self.store = store
        self.jump_threshold_sec = float(jump_threshold_sec)
        self._mono = monotonic
        self._wall = wall
        self._lock = threading.RLock()
        self._jumps: list[ClockJump] = []
        self._synced = False  # anchored to a real server answer in this process

        mono_now, wall_now = self._mono(), self._wall()
        stored = store.time_anchor() if store is not None else None
        if stored is None:
            # Never synced (dev run before enroll): best effort is the clock as it is now;
            # later changes are still ignored because time then advances with monotonic().
            base = wall_now
        else:
            bridged = wall_now + (stored.server_time - stored.wall_at)
            floor = stored.server_time + max(0.0, mono_now - stored.mono_at)
            base = bridged
            if bridged < floor - self.jump_threshold_sec:
                self._jumps.append(ClockJump(bridged - floor, floor, "restart"))
            if bridged < floor:
                base = floor
        self._anchor_server = base
        self._anchor_mono = mono_now
        self._last_mono, self._last_wall = mono_now, wall_now
        self._last_now = base
        if store is not None and stored is not None:
            self._persist()

    # -- reading time ------------------------------------------------------------------
    def now(self) -> float:
        """Trusted epoch seconds (UTC). Use this for counters, schedules and event `ts`."""
        with self._lock:
            value = self._anchor_server + (self._mono() - self._anchor_mono)
            if value < self._last_now:
                value = self._last_now
            self._last_now = value
            return value

    def day_key(self, tz: str | None = DEFAULT_TZ) -> str:
        return day_key(self.now(), tz)

    def local_now(self, tz: str | None = DEFAULT_TZ) -> datetime:
        return local_datetime(self.now(), tz)

    @property
    def synced(self) -> bool:
        """True once a server time arrived in this process (else the anchor is a bridge)."""
        return self._synced

    def clock_offset(self) -> float:
        """System clock minus trusted time, in seconds (> 0: the PC clock is ahead)."""
        with self._lock:
            return self._wall() - self.now()

    # -- feeding time ------------------------------------------------------------------
    def on_server_time(self, server_time: float, mono_at: float | None = None) -> float:
        """Re-anchor on a server answer. `mono_at` = monotonic() when the reply arrived.

        Returns the correction applied (server minus our previous estimate), for logs/tests.
        """
        if isinstance(server_time, bool) or not isinstance(server_time, int | float):
            raise TypeError("server_time must be a number")
        if server_time <= 0:
            raise ValueError("server_time must be a positive epoch timestamp")
        with self._lock:
            mono_at = self._mono() if mono_at is None else mono_at
            estimate = self._anchor_server + (mono_at - self._anchor_mono)
            self._anchor_server, self._anchor_mono = float(server_time), mono_at
            self._last_now = self._anchor_server + (self._mono() - mono_at)
            self._synced = True
            self._persist()
            return float(server_time) - estimate

    def tick(self) -> ClockJump | None:
        """Call about once a second: detects a system clock change since the previous tick."""
        with self._lock:
            mono_now, wall_now = self._mono(), self._wall()
            delta = (wall_now - self._last_wall) - (mono_now - self._last_mono)
            self._last_mono, self._last_wall = mono_now, wall_now
            if abs(delta) <= self.jump_threshold_sec:
                return None
            jump = ClockJump(delta, self.now(), "running")
            self._jumps.append(jump)
            self._persist()  # restart bridge now pairs trusted time with the new clock
            return jump

    def checkpoint(self) -> None:
        """Persist the current trusted time as anchor (keeps the restart lower bound fresh)."""
        with self._lock:
            mono_now = self._mono()
            self._anchor_server = self.now()
            self._anchor_mono = mono_now
            self._persist()

    # -- heartbeat ---------------------------------------------------------------------
    def pending_jumps(self) -> list[ClockJump]:
        with self._lock:
            return list(self._jumps)

    def tamper_report(self) -> tuple[dict[str, object], int]:
        """(`clock_tamper` field of the next heartbeat, number of jumps it covers) — P-2.

        `delta_sec` is the largest change by absolute value. Pass the count to `clear_tamper()`
        only after the server accepted the heartbeat, so a report is never lost offline and a
        jump seen meanwhile is kept for the next one.
        """
        with self._lock:
            if not self._jumps:
                return {"detected": False, "delta_sec": 0}, 0
            worst = max(self._jumps, key=lambda j: abs(j.delta_sec))
            return {"detected": True, "delta_sec": round(worst.delta_sec, 1)}, len(self._jumps)

    def clear_tamper(self, count: int) -> None:
        """Forget the first `count` jumps (those in a report the server accepted)."""
        with self._lock:
            del self._jumps[: max(0, count)]

    # -- internal ----------------------------------------------------------------------
    def _persist(self) -> None:
        if self.store is None:
            return
        # "Trusted time T at monotonic M, while the system clock read W" — W - T is the offset
        # the next restart uses to bridge over the monotonic reset.
        mono_now, wall_now = self._mono(), self._wall()
        trusted = max(self._anchor_server + (mono_now - self._anchor_mono), self._last_now)
        self.store.save_time_anchor(TimeAnchor(trusted, mono_now, wall_now))
