"""Weekly allow/deny schedule: 7 days × 48 half-hour slots (F1-2).

`body.schedule` is 7 strings (Monday first) of 48 characters `0`/`1`; slot *k* covers
local times [k·30′, (k+1)·30′) in the policy timezone, `1` = the computer may be used.
All functions take an aware local datetime from `engine.timekeeper` (trusted time, M6).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta

SLOTS_PER_DAY = 48
SLOT = timedelta(minutes=30)
_WEEK_SLOTS = 7 * SLOTS_PER_DAY
ALWAYS_OPEN: tuple[str, ...] = ("1" * SLOTS_PER_DAY,) * 7


def normalize(schedule: object) -> tuple[str, ...]:
    """Validated copy; a malformed matrix means "always open" is *not* assumed — all closed.

    Policies are signed and schema-checked by the server, so this only guards against bugs:
    failing closed keeps the computer within the parent's intent (and NT6 features stay
    reachable because locking uses the native Windows lock screen).
    """
    if (
        isinstance(schedule, Sequence)
        and not isinstance(schedule, str)
        and len(schedule) == 7
        and all(
            isinstance(day, str) and len(day) == SLOTS_PER_DAY and set(day) <= {"0", "1"}
            for day in schedule
        )
    ):
        return tuple(schedule)
    return ("0" * SLOTS_PER_DAY,) * 7


def slot_of(local: datetime) -> tuple[int, int]:
    """(weekday 0 = Monday, slot 0..47) of a local datetime."""
    return local.weekday(), local.hour * 2 + local.minute // 30


def slot_start(local: datetime) -> datetime:
    return local.replace(minute=local.minute - local.minute % 30, second=0, microsecond=0)


def is_allowed(schedule: Sequence[str], local: datetime) -> bool:
    day, slot = slot_of(local)
    return schedule[day][slot] == "1"


def _scan(schedule: Sequence[str], local: datetime, want: str) -> datetime | None:
    """Start of the first slot after the current one whose value is `want` (≤ 1 week)."""
    day, slot = slot_of(local)
    start = slot_start(local)
    for step in range(1, _WEEK_SLOTS + 1):
        index = day * SLOTS_PER_DAY + slot + step
        d, s = divmod(index % _WEEK_SLOTS, SLOTS_PER_DAY)
        if schedule[d][s] == want:
            # Wall-clock arithmetic: slot boundaries are local times (Vietnam has no DST).
            return start + step * SLOT
    return None


def seconds_until_closed(schedule: Sequence[str], local: datetime) -> float | None:
    """Seconds left before the schedule closes the computer; 0 if closed now, None if never."""
    if not is_allowed(schedule, local):
        return 0.0
    closes = _scan(schedule, local, "0")
    return None if closes is None else (closes - local).total_seconds()


def next_open(schedule: Sequence[str], local: datetime) -> datetime | None:
    """When the computer may be used again (shown with the lock, NT4); None if never."""
    if is_allowed(schedule, local):
        return local
    return _scan(schedule, local, "1")
