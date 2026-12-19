"""What the agent must do right now: allow, warn, give grace, lock (F1-1, F1-2, F1-4, F1-6, F4-6).

`evaluate()` is a pure function: rules + trusted time + today's usage + a small immutable
`EngineState` in, a `Decision` and the next state out. The service calls it every tick and
hands the decision to the enforcer/tray. Every lock or block carries a `Reason` with a short
child-friendly message **and who set the rule** (NT4).

Order of precedence:
1. **Parent lock** (`lock_now`, F4-2) — locks at once.
2. **Parent pause** (`paused_until`, F4-6) or a **local unlock** typed at the computer after
   `offline.max_days` without server (D-002) — every control is off until that time.
3. **Machine limit** — the sooner of the weekly schedule (F1-2) and the daily quota (F1-1).
4. **App group budgets** (F1-6) — only the over-budget group's apps are blocked.

Warnings (F1-4) fire once per threshold (10, 5, 1 min by default) for each limit, per day.
When a limit is reached **after** the child got the last warning (the previous tick was in the
final minute), a grace period (`grace_sec`, 60 s) lets the child save their work, then it
applies. A limit that appears suddenly (login outside the schedule, a parent changed the
schedule or shortened the quota) applies at once: outside allowed hours the computer must lock
within 5 s (F1-2).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from engine import quota as q
from engine import schedule as sch
from engine.timekeeper import local_datetime

MACHINE = "machine"  # state key for the whole-computer limit (schedule or daily quota)
DEFAULT_WARNINGS_MIN = (10, 5, 1)
DEFAULT_GRACE_SEC = 60

# Reason codes (stable, used by tray/IPC and events) → event subject codes.
PARENT_LOCK = "parent_lock"
PAUSED = "paused"
LOCAL_UNLOCK = "local_unlock"
SCHEDULE = "schedule"
DAILY_QUOTA = "daily_quota"
GROUP_BUDGET = "group_budget"


@dataclass(frozen=True)
class Reason:
    code: str  # parent_lock | paused | local_unlock | schedule | daily_quota | group_budget
    message: str  # short Vietnamese sentence for the child (NT4)
    set_by: str  # who set the rule (NT4)
    subject: str  # event subject: "schedule", "daily", a group id, "parent"
    until: float | None = None  # epoch when it ends, if known (next open slot, end of pause)


@dataclass(frozen=True)
class LimitWarning:
    key: str  # MACHINE or a group id
    minutes: int  # threshold crossed (10, 5, 1)
    remaining_sec: float
    reason: Reason


@dataclass(frozen=True)
class Grace:
    key: str
    ends_at: float
    reason: Reason


@dataclass(frozen=True)
class ParentLock:
    """Active `lock_now` command (args carry `set_by` and an optional reason, PROTOCOL P-3)."""

    set_by: str
    reason: str | None = None


@dataclass(frozen=True)
class EngineState:
    day_key: str = ""
    warned: frozenset[tuple[str, int]] = frozenset()
    grace_since: Mapping[str, float] = field(default_factory=dict)
    final_minute: frozenset[str] = frozenset()  # keys in their last warned minute (or grace)


@dataclass(frozen=True)
class Decision:
    lock: bool
    lock_reason: Reason | None
    blocked_groups: Mapping[str, Reason]  # group id → reason; the enforcer closes those apps
    warnings: tuple[LimitWarning, ...]  # new this tick: show a toast + queue `quota_warning`
    grace: tuple[Grace, ...]  # running grace periods
    remaining_sec: float | None  # before the computer locks (None = no limit today)
    remaining_reason: Reason | None  # which limit `remaining_sec` refers to
    groups: Mapping[str, q.QuotaStatus]
    daily: q.QuotaStatus | None
    paused: Reason | None = None


def _hhmm(local: datetime) -> str:
    return local.strftime("%H:%M")


def _paused_until(body: Mapping[str, Any]) -> float | None:
    value = body.get("paused_until")
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _warning_thresholds(body: Mapping[str, Any]) -> tuple[int, ...]:
    raw = body.get("warnings_min")
    if not isinstance(raw, list):
        return DEFAULT_WARNINGS_MIN
    values = {v for v in raw if isinstance(v, int) and not isinstance(v, bool) and v > 0}
    return tuple(sorted(values, reverse=True))


def _grace_sec(body: Mapping[str, Any]) -> float:
    raw = body.get("grace_sec", DEFAULT_GRACE_SEC)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return float(DEFAULT_GRACE_SEC)
    return float(raw)


def _schedule_reason(rules: tuple[str, ...], local: datetime, set_by: str) -> Reason:
    opens = sch.next_open(rules, local)
    until = opens.timestamp() if opens else None
    if opens is None:
        message = "Bây giờ là giờ nghỉ theo lịch của bố mẹ."
    elif opens.date() == local.date():
        message = f"Bây giờ là giờ nghỉ theo lịch. Máy mở lại lúc {_hhmm(opens)}."
    else:
        message = f"Bây giờ là giờ nghỉ theo lịch. Máy mở lại {_hhmm(opens)} ngày {opens:%d/%m}."
    return Reason(SCHEDULE, message, set_by, "schedule", until)


def _daily_reason(status: q.QuotaStatus, set_by: str, tomorrow: float) -> Reason:
    minutes = round(status.limit_sec / 60)
    return Reason(
        DAILY_QUOTA,
        f"Hôm nay con đã dùng hết {minutes} phút được phép. Mai mình dùng tiếp nhé!",
        set_by,
        q.DAILY_BUCKET,
        tomorrow,
    )


def _group_reason(status: q.QuotaStatus, set_by: str, tomorrow: float) -> Reason:
    minutes = round(status.limit_sec / 60)
    return Reason(
        GROUP_BUDGET,
        f"Hôm nay nhóm “{status.bucket}” đã hết {minutes} phút. Con dùng việc khác nhé!",
        set_by,
        status.bucket,
        tomorrow,
    )


def _next_midnight(local: datetime) -> float:
    start = local.replace(hour=0, minute=0, second=0, microsecond=0)
    return (start + timedelta(days=1)).timestamp()


def evaluate(
    body: Mapping[str, Any],
    set_by: str,
    now: float,
    usage: Mapping[str, float],
    state: EngineState | None = None,
    *,
    bonus_sec: float = 0.0,
    parent_lock: ParentLock | None = None,
    foreground_group: str | None = None,
    local_unlock_until: float | None = None,
) -> tuple[Decision, EngineState]:
    """Decide for trusted time `now` (epoch) with today's `usage` (bucket → seconds).

    `body`/`set_by` come from a verified `SignedPolicy`. `foreground_group` is the app group of
    the app in use, so group warnings are only shown while that kind of app is open.
    """
    tz = body.get("timezone") if isinstance(body.get("timezone"), str) else None
    local = local_datetime(now, tz)
    today = local.strftime("%Y-%m-%d")
    state = state or EngineState()
    if state.day_key != today:  # new day: fresh warnings, no grace carried over
        state = EngineState(day_key=today)
    thresholds = _warning_thresholds(body)
    grace_sec = _grace_sec(body)
    tomorrow = _next_midnight(local)

    daily = q.daily_status(body, local, usage, bonus_sec)
    groups = q.group_statuses(body, usage)

    # 1. Parent lock — immediate, overrides a pause.
    if parent_lock is not None:
        message = parent_lock.reason or "Bố mẹ đã khóa máy. Con hỏi bố mẹ nhé!"
        reason = Reason(PARENT_LOCK, message, parent_lock.set_by, "parent")
        decision = Decision(True, reason, {}, (), (), 0.0, reason, groups, daily)
        return decision, replace(state, final_minute=frozenset(), grace_since={})

    # 2. Parent pause (F4-6) / local unlock (D-002): every control is off.
    pause_end = _paused_until(body)
    reason = None
    if local_unlock_until is not None and now < local_unlock_until:
        until_text = _hhmm(local_datetime(local_unlock_until, tz))
        message = f"Bố mẹ đã mở khóa tại máy đến {until_text}."
        reason = Reason(LOCAL_UNLOCK, message, set_by, LOCAL_UNLOCK, local_unlock_until)
    elif pause_end is not None and now < pause_end:
        message = f"Bố mẹ đang tạm nghỉ kiểm soát đến {_hhmm(local_datetime(pause_end, tz))}."
        reason = Reason(PAUSED, message, set_by, "paused", pause_end)
    if reason is not None:
        decision = Decision(False, None, {}, (), (), None, None, groups, daily, paused=reason)
        return decision, replace(state, final_minute=frozenset(), grace_since={})

    warned = set(state.warned)
    grace_since = dict(state.grace_since)
    final_minute: set[str] = set()
    final_window = (thresholds[-1] if thresholds else 1) * 60.0
    warnings: list[LimitWarning] = []
    graces: list[Grace] = []

    def limit(key: str, remaining: float, reason: Reason, show_warnings: bool) -> bool:
        """Warnings + grace for one limit; True when it applies (lock / block) now."""
        # Time was given back (parent +N minutes): allow those warnings again.
        for k, m in list(warned):
            if k == key and remaining > m * 60:
                warned.discard((k, m))
        if remaining > 0:
            grace_since.pop(key, None)
            if remaining <= final_window:
                final_minute.add(key)
            due = [m for m in thresholds if remaining <= m * 60 and (key, m) not in warned]
            if due and show_warnings:  # only marked once actually shown to the child
                warned.update((key, m) for m in due)
                warnings.append(LimitWarning(key, min(due), remaining, reason))
            return False
        started = grace_since.get(key)
        if started is None and key in state.final_minute and grace_sec > 0:
            started = grace_since[key] = now
        if started is not None and now < started + grace_sec:
            final_minute.add(key)
            graces.append(Grace(key, started + grace_sec, reason))
            return False
        return True

    # 3. Machine limit: the sooner of schedule and daily quota.
    # When the foreground app belongs to an `exempt_from_daily` group (e.g. study), the
    # schedule (bedtime/curfew) still locks the computer, while daily quota exhaustion does
    # not interrupt study apps.
    rules = sch.normalize(body.get("schedule"))
    until_closed = sch.seconds_until_closed(rules, local)
    in_exempt_group = q.is_exempt_from_daily(body, foreground_group)
    candidates: list[tuple[float, Reason]] = []
    if not in_exempt_group:
        candidates.append((daily.remaining_sec, _daily_reason(daily, set_by, tomorrow)))
    if until_closed is not None:
        closes_at = local_datetime(now + until_closed, tz)
        candidates.append((until_closed, _schedule_reason(rules, closes_at, set_by)))
    if candidates:
        remaining, reason = min(candidates, key=lambda c: c[0])
        lock = limit(MACHINE, remaining, reason, show_warnings=True)
    else:
        remaining, reason, lock = None, None, False

    # 4. App group budgets (sub-limits, D-017).
    blocked: dict[str, Reason] = {}
    for gid, status in groups.items():
        g_reason = _group_reason(status, set_by, tomorrow)
        if limit(gid, status.remaining_sec, g_reason, show_warnings=gid == foreground_group):
            blocked[gid] = g_reason

    decision = Decision(
        lock=lock,
        lock_reason=reason if lock else None,
        blocked_groups=blocked,
        warnings=tuple(warnings),
        grace=tuple(graces),
        remaining_sec=remaining,
        remaining_reason=reason,
        groups=groups,
        daily=daily,
    )
    next_state = EngineState(today, frozenset(warned), grace_since, frozenset(final_minute))
    return decision, next_state
