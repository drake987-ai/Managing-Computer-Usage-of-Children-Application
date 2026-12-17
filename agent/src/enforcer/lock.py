"""Lock controller (D-008, F1-1, F1-2, NT4, NT6): apply the engine's lock decision.

The service calls :meth:`LockController.tick` every second with the ``Decision`` from
``engine.decision.evaluate`` and whether the Windows session is locked right now:

* A lock period starts (quota used up after the grace period, outside the schedule, parent
  ``lock_now``) → the tray is asked to show the explanation window (reason + who set the rule,
  NT4/D-008) and the session is locked at once with Windows' own lock screen. One ``locked``
  event (subject = the reason's subject: ``schedule``, ``daily``, ``parent``).
* The child unlocks Windows during the lock period (they know the Windows password) → the
  explanation is shown again and the session is locked again after ``relock_delay_sec``
  (default 2 s, so with a 1 s tick it is locked again in ≤ 5 s, D-008). Another ``locked``
  event, at most one per ``event_window``.
* A failed lock request is retried every ``retry_sec``. Right after a request, Windows needs a
  moment to report the session as locked: that is not taken as a re-open (``settle_sec``).
* The period ends (new day, parent added time, schedule opens) → nothing to undo: the child
  signs in to Windows as usual.

The controller never draws on screen and never blocks Windows' lock screen (NT6, CAM2).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from storage.store import new_event
from winapi.lock import SessionLocker

log = logging.getLogger(__name__)

RELOCK_DELAY_SEC = 2.0
RETRY_SEC = 2.0
SETTLE_SEC = 3.0
EVENT_WINDOW = 60.0


@dataclass(frozen=True)
class LockNotice:
    """Tray explanation window for a lock (D-008: ordinary window, closable, not a lock)."""

    code: str  # schedule | daily_quota | parent_lock
    message: str
    set_by: str
    until: float | None  # when the computer opens again, if known
    relock: bool  # True when the child had unlocked Windows during the lock period


EventSink = Callable[[dict[str, Any]], Any]
NoticeSink = Callable[[LockNotice], Any]


@dataclass
class LockTick:
    locking: bool  # a lock period is in progress
    requested: bool  # a lock request was sent to Windows this tick
    notified: bool  # the tray was asked to explain this tick


class LockController:
    def __init__(
        self,
        locker: SessionLocker,
        *,
        events: EventSink | None = None,
        notices: NoticeSink | None = None,
        clock: Callable[[], float] = time.time,
        relock_delay_sec: float = RELOCK_DELAY_SEC,
        retry_sec: float = RETRY_SEC,
        settle_sec: float = SETTLE_SEC,
        event_window: float = EVENT_WINDOW,
    ) -> None:
        self.locker = locker
        self.events, self.notices, self.clock = events, notices, clock
        self.relock_delay_sec = relock_delay_sec
        self.retry_sec = retry_sec
        self.settle_sec = settle_sec
        self.event_window = event_window
        self._reset()

    def _reset(self) -> None:
        self._active = False
        self._due_at: float | None = None  # when to send the next lock request
        self._requested_at: float | None = None  # last successful request (settling)
        self._explained = False  # tray told about the current unlocked stretch
        self._last_event: float | None = None

    @property
    def locking(self) -> bool:
        return self._active

    def _emit(self, now: float, reason: Any, policy_id: int | None) -> None:
        if self._last_event is not None and 0 <= now - self._last_event < self.event_window:
            return
        self._last_event = now
        if not self.events:
            return
        try:
            self.events(new_event(now, "locked", reason.subject, 0, policy_id))
        except Exception as exc:  # noqa: BLE001 — recording must never stop the lock
            log.warning("ghi sự kiện locked lỗi: %s", type(exc).__name__)

    def _explain(self, reason: Any, relock: bool) -> None:
        if not self.notices:
            return
        try:
            self.notices(
                LockNotice(reason.code, reason.message, reason.set_by, reason.until, relock)
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("báo tray lỗi: %s", type(exc).__name__)

    def tick(
        self, lock: bool, reason: Any, session_locked: bool, policy_id: int | None = None
    ) -> LockTick:
        """`lock`/`reason` = `Decision.lock`/`Decision.lock_reason` (reason has code, message,
        set_by, subject, until — NT4)."""
        now = self.clock()
        if not lock or reason is None:
            if self._active:
                self._reset()
            return LockTick(False, False, False)

        first = not self._active
        self._active = True
        if session_locked:
            self._due_at = None
            self._requested_at = None
            self._explained = False  # the next unlock is a new re-open
            return LockTick(True, False, False)

        if self._requested_at is not None and now - self._requested_at < self.settle_sec:
            return LockTick(True, False, False)  # Windows is still switching to the lock screen

        notified = False
        if not self._explained:
            self._explain(reason, relock=not first)
            self._explained = notified = True
            self._due_at = now if first else now + self.relock_delay_sec

        if self._requested_at is not None:  # requested, settled, still unlocked → retry
            self._requested_at = None
            self._due_at = now
        if self._due_at is None or now < self._due_at:
            return LockTick(True, False, notified)

        ok = False
        try:
            ok = self.locker.lock()
        except OSError as exc:
            log.warning("khóa máy lỗi: %s", type(exc).__name__)
        if ok:
            self._requested_at = now
            self._due_at = None
            self._emit(now, reason, policy_id)
        else:
            self._due_at = now + self.retry_sec
        return LockTick(True, True, notified)
