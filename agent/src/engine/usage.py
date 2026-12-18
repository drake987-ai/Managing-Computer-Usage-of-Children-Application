"""Real usage time (F1-3): only time when the session is unlocked and someone is active.

Every service tick hands `UsageMeter.tick()` the trusted time (M6) and an `ActivitySample`
(`winapi.activity` on Windows, `winapi.fakes.FakeActivity` in tests):

* session **locked** (or nobody logged on) → not counted;
* no keyboard/mouse input for more than `idle_limit_sec` (5 min) → not counted from then on.
  The first 5 minutes without input still count (reading, watching a lesson video);
* idle time unknown → counted (never gives free time).

Counted seconds go to the `daily` bucket and, if the app in use belongs to a group, to that
group's bucket (D-017: the daily quota includes everything). An interval that crosses local
midnight is split between the two days. A gap between ticks longer than `max_gap_sec` (sleep,
hibernation, a stalled service) only counts `max_gap_sec`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from engine.quota import DAILY_BUCKET
from engine.timekeeper import DEFAULT_TZ, local_datetime
from storage import AgentStore

IDLE_LIMIT_SEC = 5 * 60
MAX_GAP_SEC = 15.0

ACTIVE, IDLE, LOCKED = "active", "idle", "locked"  # also the heartbeat `state` values (P-2)


class ActivitySampleLike(Protocol):
    idle_sec: float | None
    locked: bool


@dataclass(frozen=True)
class UsageTick:
    state: str  # active | idle | locked
    counted_sec: float
    day_key: str


def classify(sample: ActivitySampleLike, idle_limit_sec: float = IDLE_LIMIT_SEC) -> str:
    if sample.locked:
        return LOCKED
    if sample.idle_sec is not None and sample.idle_sec > idle_limit_sec:
        return IDLE
    return ACTIVE


def split_by_day(start: float, end: float, tz: str | None) -> list[tuple[str, float]]:
    """[(day_key, seconds)] of the interval [start, end) in local days."""
    parts: list[tuple[str, float]] = []
    while end > start:
        local = local_datetime(start, tz)
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
        cut = min(end, midnight.timestamp())
        parts.append((local.strftime("%Y-%m-%d"), cut - start))
        start = cut
    return parts


class UsageMeter:
    def __init__(
        self,
        store: AgentStore,
        *,
        idle_limit_sec: float = IDLE_LIMIT_SEC,
        max_gap_sec: float = MAX_GAP_SEC,
    ) -> None:
        self.store = store
        self.idle_limit_sec = idle_limit_sec
        self.max_gap_sec = max_gap_sec
        self._last: float | None = None

    def tick(
        self,
        now: float,
        sample: ActivitySampleLike,
        group: str | None = None,
        tz: str | None = DEFAULT_TZ,
        *,
        exempt_from_daily: bool = False,
    ) -> UsageTick:
        """Count the time since the previous tick if the computer was really in use.

        When ``exempt_from_daily`` is True and ``group`` is set (e.g. ``study``), counted
        seconds go only into that group's independent bucket instead of ``daily``.
        """
        state = classify(sample, self.idle_limit_sec)
        last, self._last = self._last, now
        day = local_datetime(now, tz).strftime("%Y-%m-%d")
        if last is None or now <= last or state != ACTIVE:
            return UsageTick(state, 0.0, day)
        start = max(last, now - self.max_gap_sec)
        counted = 0.0
        for day_key, seconds in split_by_day(start, now, tz):
            if group and group != DAILY_BUCKET:
                self.store.add_usage(day_key, group, seconds)
                if not exempt_from_daily:
                    self.store.add_usage(day_key, DAILY_BUCKET, seconds)
            else:
                self.store.add_usage(day_key, DAILY_BUCKET, seconds)
            counted += seconds
        return UsageTick(state, counted, day)
