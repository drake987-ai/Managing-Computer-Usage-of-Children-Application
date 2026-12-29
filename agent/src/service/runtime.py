"""The agent's main loop: ties the engine to the enforcers (ARCHITECTURE §4, D-1).

Every second (`AgentRuntime.tick`):

1. trusted time (`Timekeeper.tick`, M6) and the current verified policy;
2. a new policy version → app controller + DNS proxy rules swapped in;
3. idle / session-lock sample → `UsageMeter` counts real use (F1-3);
4. `engine.decision.evaluate` with today's usage, the minutes the parent added today and an
   active parent lock (both survive a restart: `agent_state`, schema v3);
5. new warnings → ``quota_warning`` events + tray notices (F1-4);
6. `LockController.tick` (D-008), every ``app_scan_sec`` `AppController.scan` (F2-1/F2-2),
   every ``dns_check_sec`` `DnsGuard.check` (F2-7), every minute a time checkpoint.

`on_command` handles server commands from the WebSocket or heartbeat (P-3): ``lock_now``,
``unlock``, ``add_minutes``, ``purge_data``, ``policy_updated``, ``request_answered``.
Notices for the tray (lock explanation, closed app, blocked site, warnings, answers) go to one
``notices`` callback — `service.ipc.TrayLink.push` hands them to the tray (D-004). The app group
in the foreground comes from the tray's heartbeat (``foreground_group``, F1-6).

A failing step is logged (no names, NT2) and the loop carries on: one bad tick must never stop
enforcement (M5).

F5-9 (no hidden mode): when someone uses the unlocked computer and the tray icon has not said
it is visible (``TrayWatch``), the agent **stops controlling** — no lock, no closed apps, DNS
only forwards, no time counted — logs it, and the heartbeat state becomes ``no_tray`` so the
parent sees it in the audit log. Control resumes as soon as the tray is back.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from enforcer.apps import AppController
from enforcer.dns_guard import DnsGuard
from enforcer.lock import LockController
from engine.decision import Decision, EngineState, ParentLock, evaluate
from engine.offline import LocalUnlock
from engine.timekeeper import Timekeeper
from engine.usage import ACTIVE, UsageMeter
from storage import AgentStore
from storage.store import new_event

log = logging.getLogger(__name__)

TICK_SEC = 1.0
APP_SCAN_SEC = 2.0
DNS_CHECK_SEC = 30.0
CHECKPOINT_SEC = 60.0
TRAY_GRACE_SEC = 120.0  # after logon/unlock or service start: time for the tray to start
TRAY_TIMEOUT_SEC = 30.0  # tray heartbeats every 5 s
NO_TRAY = "no_tray"  # heartbeat state (P-2) while control is stopped (F5-9)
MAX_ADD_MINUTES = 240
REASON_MAX = 80


class ActivityProbe(Protocol):
    def sample(self) -> Any: ...  # winapi.activity.ActivitySample


class PolicySource(Protocol):
    @property
    def current(self) -> Any: ...  # sync.policy.PolicyKeeper.current → SignedPolicy | None


class DnsRules(Protocol):
    def update_from_policy(self, body: Mapping[str, Any], set_by: str, policy_id: int) -> None: ...


class TrayWatch:
    """F5-9: is the tray icon missing while someone uses the computer?"""

    def __init__(
        self,
        beat_age: Callable[[], float | None],
        *,
        grace_sec: float = TRAY_GRACE_SEC,
        timeout_sec: float = TRAY_TIMEOUT_SEC,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.beat_age, self.grace_sec, self.timeout_sec = beat_age, grace_sec, timeout_sec
        self._mono = monotonic
        self._open_since: float | None = None

    def missing(self, session_locked: bool) -> bool:
        if session_locked:  # Windows lock screen / nobody logged on: no tray expected
            self._open_since = None
            return False
        now = self._mono()
        if self._open_since is None:
            self._open_since = now
        if now - self._open_since < self.grace_sec:
            return False
        age = self.beat_age()
        return age is None or age > self.timeout_sec


@dataclass(frozen=True)
class CommandNotice:
    """A server command the tray should show (e.g. the parent answered a request, NT3)."""

    type: str
    args: Mapping[str, Any]


class AgentRuntime:
    def __init__(
        self,
        store: AgentStore,
        timekeeper: Timekeeper,
        policies: PolicySource,
        activity: ActivityProbe,
        *,
        apps: AppController | None = None,
        lock: LockController | None = None,
        local_unlock: LocalUnlock | None = None,
        dns: DnsRules | None = None,
        dns_guard: DnsGuard | None = None,
        notices: Callable[[Any], Any] | None = None,
        refresh_policy: Callable[[], Any] | None = None,
        foreground_group: Callable[[], str | None] | None = None,
        tray_watch: TrayWatch | None = None,
        app_scan_sec: float = APP_SCAN_SEC,
        dns_check_sec: float = DNS_CHECK_SEC,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.store, self.timekeeper, self.policies = store, timekeeper, policies
        self.activity = activity
        self.apps, self.lock, self.local_unlock = apps, lock, local_unlock
        self.dns, self.dns_guard = dns, dns_guard
        self.notices = notices
        self.refresh_policy = refresh_policy
        self.foreground_group = foreground_group  # tray heartbeat → app group (IPC, D-024)
        self.tray_watch = tray_watch
        self.suspended = False  # F5-9: control stopped because the tray icon is missing
        self.app_scan_sec, self.dns_check_sec = app_scan_sec, dns_check_sec
        self._mono = monotonic
        self.usage = UsageMeter(store)
        self.engine_state: EngineState | None = None
        self.decision: Decision | None = None  # last decision (IPC /state, P4)
        self.state = ACTIVE  # heartbeat `state` (P-2)
        self._applied: tuple[int, int] | None = None  # (policy_id, version) in the enforcers
        self._next: dict[str, float] = {}
        self._dns_check: threading.Thread | None = None  # running dns_guard.check
        self._lock = threading.RLock()

    # --- helpers ------------------------------------------------------------------------
    def _notify(self, notice: Any) -> None:
        if self.notices is None:
            return
        try:
            self.notices(notice)
        except Exception as exc:  # noqa: BLE001
            log.warning("báo tray lỗi: %s", type(exc).__name__)

    def _due(self, name: str, every: float) -> bool:
        now = self._mono()
        if now < self._next.get(name, float("-inf")):
            return False
        self._next[name] = now + every
        return True

    @staticmethod
    def _tz(body: Mapping[str, Any]) -> str | None:
        tz = body.get("timezone")
        return tz if isinstance(tz, str) else None

    def _apply_policy(self, policy: Any) -> None:
        key = (policy.policy_id, policy.version)
        if key == self._applied:
            return
        if self.apps is not None:
            self.apps.update_policy(policy.body, policy.set_by, policy.policy_id)
        if self.dns is not None:
            self.dns.update_from_policy(policy.body, policy.set_by, policy.policy_id)
        self._applied = key

    def _safe(self, name: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 — M5: one failing part must not stop the rest
            log.warning("bước %s lỗi: %s", name, type(exc).__name__)
            return None

    # --- main tick ----------------------------------------------------------------------
    def tick(self) -> Decision | None:
        with self._lock:
            self.timekeeper.tick()
            now = self.timekeeper.now()
            policy = self.policies.current
            if policy is None:  # not enrolled yet / no rules: nothing to enforce
                return None
            self._safe("policy", lambda: self._apply_policy(policy))
            body, tz = policy.body, self._tz(policy.body)

            sample = self.activity.sample()
            if self.tray_watch is not None and self.tray_watch.missing(sample.locked):
                self._suspend(policy.policy_id, sample.locked)
                return None
            if self.suspended:
                self._resume()
            group = (
                self._safe("foreground", self.foreground_group)
                if self.foreground_group is not None
                else None
            )
            used = self.usage.tick(now, sample, group, tz)
            self.state = used.state
            st = self.store.agent_state()
            bonus = st.bonus_sec if st.bonus_day == used.day_key else 0.0
            parent = (
                ParentLock(st.parent_lock_by, st.parent_lock_reason) if st.parent_lock_by else None
            )
            unlock_until = self.local_unlock.active_until(now) if self.local_unlock else None
            decision, self.engine_state = evaluate(
                body,
                policy.set_by,
                now,
                self.store.usage(used.day_key),
                self.engine_state,
                bonus_sec=bonus,
                parent_lock=parent,
                foreground_group=group,
                local_unlock_until=unlock_until,
            )
            self.decision = decision

            for w in decision.warnings:
                self._safe(
                    "warning",
                    lambda w=w: self.store.enqueue_event(
                        new_event(now, "quota_warning", w.reason.subject, 0, policy.policy_id)
                    ),
                )
                self._notify(w)
            if self.lock is not None:
                lock = self.lock
                self._safe(
                    "lock",
                    lambda: lock.tick(
                        decision.lock, decision.lock_reason, sample.locked, policy.policy_id
                    ),
                )
            if self.apps is not None and self._due("apps", self.app_scan_sec):
                apps = self.apps
                self._safe(
                    "apps",
                    lambda: apps.scan(decision.blocked_groups, enforce=decision.paused is None),
                )
            if self.dns_guard is not None and self._due("dns", self.dns_check_sec):
                self._start_dns_check(self.dns_guard)
            if self._due("checkpoint", CHECKPOINT_SEC):
                self._safe("checkpoint", self.timekeeper.checkpoint)
            return decision

    def _start_dns_check(self, guard: DnsGuard) -> None:
        """Check the adapters on another thread: it starts powershell.exe, which can take tens of
        seconds on a busy computer. In the tick it would stop the time count (F1-3) and delay
        the lock (F1-2). A check still running is not started twice."""
        if self._dns_check is not None and self._dns_check.is_alive():
            return
        self._dns_check = threading.Thread(
            target=lambda: self._safe("dns_guard", guard.check), name="ogk-dns-guard", daemon=True
        )
        self._dns_check.start()

    def run(self, stop: threading.Event, tick_sec: float = TICK_SEC) -> None:
        while not stop.is_set():
            started = self._mono()
            self._safe("tick", self.tick)
            stop.wait(max(0.0, tick_sec - (self._mono() - started)))

    # --- F5-9 ---------------------------------------------------------------------------
    def _set_dns_enforcing(self, enforcing: bool) -> None:
        setter = getattr(self.dns, "set_enforcing", None)
        if setter is not None:
            self._safe("dns_enforcing", lambda: setter(enforcing))

    def _suspend(self, policy_id: int, session_locked: bool) -> None:
        if not self.suspended:
            log.warning("không thấy biểu tượng khay: tạm dừng kiểm soát (F5-9)")
            self.suspended = True
            self._set_dns_enforcing(False)
        self.state, self.decision = NO_TRAY, None
        if self.lock is not None:  # end a lock period in progress; never lock without the icon
            lock = self.lock
            self._safe("lock", lambda: lock.tick(False, None, session_locked, policy_id))
        if self._due("checkpoint", CHECKPOINT_SEC):
            self._safe("checkpoint", self.timekeeper.checkpoint)

    def _resume(self) -> None:
        log.warning("biểu tượng khay đã hiện lại: tiếp tục kiểm soát")
        self.suspended = False
        self._set_dns_enforcing(True)

    # --- server commands (P-3) ----------------------------------------------------------
    def on_command(self, cmd: Mapping[str, Any]) -> None:
        typ = cmd.get("type")
        args = cmd.get("args") if isinstance(cmd.get("args"), Mapping) else {}
        with self._lock:
            if typ == "lock_now":
                set_by = args.get("set_by") if isinstance(args.get("set_by"), str) else ""
                reason = args.get("reason") if isinstance(args.get("reason"), str) else None
                self.store.update_agent_state(
                    parent_lock_by=set_by.strip()[:REASON_MAX] or "Bố mẹ",
                    parent_lock_reason=reason.strip()[:REASON_MAX] if reason else None,
                )
            elif typ == "unlock":
                self.store.update_agent_state(parent_lock_by=None, parent_lock_reason=None)
            elif typ == "add_minutes":
                minutes = args.get("minutes")
                if isinstance(minutes, bool) or not isinstance(minutes, int):
                    return
                if not 0 < minutes <= MAX_ADD_MINUTES:
                    return
                self._add_bonus(minutes * 60.0)
                policy = self.policies.current
                self._safe(
                    "override_event",
                    lambda: self.store.enqueue_event(
                        new_event(
                            self.timekeeper.now(),
                            "override_granted",
                            "add_minutes",
                            minutes * 60,
                            policy.policy_id if policy else None,
                        )
                    ),
                )
            elif typ == "purge_data":
                self.store.purge_activity(self._today())
            elif typ == "policy_updated":
                if self.refresh_policy is not None:
                    self._safe("refresh_policy", self.refresh_policy)
            elif typ == "request_answered":
                self._notify(CommandNotice("request_answered", dict(args)))

    def _today(self) -> str:
        policy = self.policies.current
        return self.timekeeper.day_key(self._tz(policy.body) if policy else None)

    def _add_bonus(self, seconds: float) -> None:
        today = self._today()
        st = self.store.agent_state()
        current = st.bonus_sec if st.bonus_day == today else 0.0
        self.store.update_agent_state(bonus_day=today, bonus_sec=current + seconds)
