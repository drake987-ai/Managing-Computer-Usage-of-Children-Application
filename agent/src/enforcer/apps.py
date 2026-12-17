"""App controller (F2-1, F2-2, NT4): allow/block programs by file name **and** SHA-256.

Every scan (the service calls :meth:`AppController.scan` every ~2 s):

1. List processes in user sessions (session 0 = services is never touched).
2. Identify each new process once: lower-case file name + SHA-256 of its executable. Hashes are
   cached by path and only recomputed when the file's size or modification time changes, so a
   renamed copy (``notepad.exe`` → ``game.exe``) is still recognised by its content.
3. Decide (most specific first):
   a. SHA-256 on the allow list → allowed; b. SHA-256 on the block list → blocked;
   c. name on the allow list → allowed; d. name on the block list → blocked;
   e. the app's group is over its daily budget (``Decision.blocked_groups``, F1-6) → blocked;
   f. otherwise allowed.
   An allow rule that carries a SHA-256 only matches that exact file (renaming another program
   to an allowed name does not get it through); a block rule matches by either key.
4. Blocked → end the process **and** ask the tray to explain why and who set the rule
   (F2-2, NT4: never silent), plus a ``blocked_app`` event — both at most once per app per
   minute, the kill every time.
5. ``app_start`` when the first process of an app appears, ``app_stop`` with the run time when
   the last one ends. Events carry only the file name (F3-1, NT2) — never a path or title.

Windows' own processes, the accessibility tools and the agent itself are never ended (NT6, M5).
Their protection is by name **and** location under the Windows folder, which a child account
cannot write to, so naming a game ``explorer.exe`` does not protect it.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from engine.quota import match_group
from storage.store import new_event
from winapi.processes import ProcessInfo, ProcessSource

log = logging.getLogger(__name__)

NOTICE_WINDOW = 60.0  # one tray explanation + one blocked_app event per app per minute
HASH_CHUNK = 1 << 20
MAX_HASH_BYTES = 1 << 30  # larger files are matched by name only (hashing would stall a scan)

# Windows itself, the shell, and accessibility / help tools (NT6: emergency features stay usable).
PROTECTED_NAMES = frozenset(
    {
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "explorer.exe",
        "sihost.exe",
        "taskhostw.exe",
        "ctfmon.exe",
        "conhost.exe",
        "dllhost.exe",
        "runtimebroker.exe",
        "searchhost.exe",
        "searchindexer.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "shellhost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
        "systemsettings.exe",
        "lockapp.exe",
        "logonui.exe",
        "userinit.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wudfhost.exe",
        "smartscreen.exe",
        "securityhealthsystray.exe",
        "taskmgr.exe",
        "consent.exe",
        "werfault.exe",
        # accessibility (NT6)
        "osk.exe",
        "tabtip.exe",
        "narrator.exe",
        "magnify.exe",
        "atbroker.exe",
        "utilman.exe",
        "voiceaccess.exe",
    }
)


def _windows_dir() -> str:
    root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.normcase(os.path.abspath(root)) + os.sep


def is_protected(proc: ProcessInfo, windows_dir: str | None = None) -> bool:
    """A Windows component (by name, and by path when known) that must never be ended."""
    if proc.name.lower() not in PROTECTED_NAMES:
        return False
    if proc.exe is None:  # cannot tell where it lives: err on the side of not killing Windows
        return True
    return os.path.normcase(os.path.abspath(proc.exe)).startswith(windows_dir or _windows_dir())


class ExeHasher:
    """SHA-256 of executable files, cached by path + size + modification time (F2-1)."""

    def __init__(self, max_bytes: int = MAX_HASH_BYTES, cache_size: int = 1024) -> None:
        self.max_bytes = max_bytes
        self.cache_size = cache_size
        self._cache: OrderedDict[str, tuple[int, int, str]] = OrderedDict()
        self.computed = 0  # number of files actually read (tests check the cache works)

    def sha256(self, path: str) -> str | None:
        key = os.path.normcase(os.path.abspath(path))
        try:
            st = os.stat(key)
        except OSError:
            return None
        cached = self._cache.get(key)
        if cached and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
            self._cache.move_to_end(key)
            return cached[2]
        if st.st_size > self.max_bytes:
            return None
        digest = hashlib.sha256()
        try:
            with open(key, "rb") as fh:
                while chunk := fh.read(HASH_CHUNK):
                    digest.update(chunk)
        except OSError:
            return None
        self.computed += 1
        value = digest.hexdigest()
        self._cache[key] = (st.st_size, st.st_mtime_ns, value)
        self._cache.move_to_end(key)
        while len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)
        return value


class AppAction(Enum):
    ALLOW = "allow"
    BLOCK = "block"


APP_RULE = "app_rule"
GROUP_BUDGET = "group_budget"
DEFAULT_BLOCK_MESSAGE = "Ứng dụng này chưa được bố mẹ cho phép dùng."


@dataclass(frozen=True)
class AppVerdict:
    action: AppAction
    code: str | None = None  # app_rule | group_budget
    message: str = ""  # short sentence for the child (NT4)
    set_by: str = ""  # who set the rule (NT4)
    matched_by: str | None = None  # "sha256" | "name" | "group" — for tests/explanations


ALLOWED = AppVerdict(AppAction.ALLOW)


@dataclass(frozen=True)
class AppRules:
    """Parent's app lists from a verified policy body (`apps.block/allow`, `app_groups`)."""

    set_by: str = ""
    block_hash: Mapping[str, str | None] = field(default_factory=dict)  # sha → reason text
    block_name: Mapping[str, str | None] = field(default_factory=dict)
    allow_hash: frozenset[str] = frozenset()
    allow_name: frozenset[str] = frozenset()
    body: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_policy(cls, body: Mapping[str, Any], set_by: str) -> AppRules:
        apps = body.get("apps") if isinstance(body.get("apps"), Mapping) else {}
        block_hash: dict[str, str | None] = {}
        block_name: dict[str, str | None] = {}
        allow_hash: set[str] = set()
        allow_name: set[str] = set()
        for rule in _rules(apps.get("block")):
            reason = rule.get("reason") if isinstance(rule.get("reason"), str) else None
            if sha := _sha(rule):
                block_hash.setdefault(sha, reason)
            if name := _name(rule):
                block_name.setdefault(name, reason)
        for rule in _rules(apps.get("allow")):
            if sha := _sha(rule):
                allow_hash.add(sha)  # pinned to this exact file: the name is not enough
            elif name := _name(rule):
                allow_name.add(name)
        return cls(
            set_by, block_hash, block_name, frozenset(allow_hash), frozenset(allow_name), body
        )

    @property
    def needs_hash(self) -> bool:
        if self.block_hash or self.allow_hash:
            return True
        groups = self.body.get("app_groups") or []
        return any(
            _sha(m) for g in groups if isinstance(g, Mapping) for m in _rules(g.get("match"))
        )

    def _blocked(self, reason: str | None, matched_by: str) -> AppVerdict:
        message = reason.strip() if reason and reason.strip() else DEFAULT_BLOCK_MESSAGE
        return AppVerdict(AppAction.BLOCK, APP_RULE, message, self.set_by, matched_by)

    def decide(
        self,
        name: str,
        sha256: str | None,
        blocked_groups: Mapping[str, Any] | None = None,
    ) -> AppVerdict:
        name = name.lower()
        sha256 = sha256.lower() if sha256 else None
        if sha256 and sha256 in self.allow_hash:
            return ALLOWED
        if sha256 and sha256 in self.block_hash:
            return self._blocked(self.block_hash[sha256], "sha256")
        if name in self.allow_name:
            return ALLOWED
        if name in self.block_name:
            return self._blocked(self.block_name[name], "name")
        if blocked_groups:
            group = match_group(self.body, name, sha256)
            if group is not None and group in blocked_groups:
                reason = blocked_groups[group]  # engine.decision.Reason (message + set_by)
                message = getattr(reason, "message", "") or DEFAULT_BLOCK_MESSAGE
                set_by = getattr(reason, "set_by", "") or self.set_by
                return AppVerdict(AppAction.BLOCK, GROUP_BUDGET, message, set_by, "group")
        return ALLOWED


def _rules(value: Any) -> Iterable[Mapping[str, Any]]:
    return [r for r in value if isinstance(r, Mapping)] if isinstance(value, list) else []


def _sha(rule: Mapping[str, Any]) -> str | None:
    v = rule.get("sha256")
    return v.lower() if isinstance(v, str) and len(v) == 64 else None


def _name(rule: Mapping[str, Any]) -> str | None:
    v = rule.get("name")
    return v.lower() if isinstance(v, str) and v else None


@dataclass(frozen=True)
class AppBlockNotice:
    """What the tray shows after closing an app (F2-2, NT4)."""

    app: str  # file name, e.g. "game.exe"
    message: str
    set_by: str
    code: str  # app_rule | group_budget


EventSink = Callable[[dict[str, Any]], Any]
NoticeSink = Callable[[AppBlockNotice], Any]


@dataclass
class ScanReport:
    started: list[str] = field(default_factory=list)
    stopped: list[tuple[str, int]] = field(default_factory=list)  # (app, seconds)
    blocked: list[tuple[str, AppVerdict]] = field(default_factory=list)
    kill_failed: list[str] = field(default_factory=list)


@dataclass
class _Running:
    since: float
    keys: set[tuple[int, float]]


class AppController:
    def __init__(
        self,
        processes: ProcessSource,
        *,
        hasher: ExeHasher | None = None,
        events: EventSink | None = None,
        notices: NoticeSink | None = None,
        clock: Callable[[], float] = time.time,
        notice_window: float = NOTICE_WINDOW,
        protected_pids: Callable[[], Iterable[int]] | None = None,
        windows_dir: str | None = None,
    ) -> None:
        self.processes = processes
        self.hasher = hasher or ExeHasher()
        self.events, self.notices, self.clock = events, notices, clock
        self.notice_window = notice_window
        self.protected_pids = protected_pids or (lambda: ())
        self.windows_dir = windows_dir
        self.rules = AppRules()
        self.policy_id: int | None = None
        self._ident: dict[tuple[int, float], tuple[str, str | None, bool]] = {}
        self._running: dict[str, _Running] = {}
        self._last_notice: dict[str, float] = {}

    def update_policy(self, body: Mapping[str, Any], set_by: str, policy_id: int | None) -> None:
        self.rules = AppRules.from_policy(body, set_by)
        self.policy_id = policy_id
        # Hashes may now be needed for processes identified without one: identify again.
        self._ident = {k: v for k, v in self._ident.items() if v[1] is not None}

    # --- helpers ------------------------------------------------------------------------
    def _emit(self, now: float, typ: str, subject: str, duration: int = 0) -> None:
        if not self.events:
            return
        try:
            self.events(new_event(now, typ, subject, duration, self.policy_id))
        except Exception as exc:  # noqa: BLE001 — recording must never stop enforcement
            log.warning("ghi sự kiện app lỗi: %s", type(exc).__name__)

    def _identify(self, proc: ProcessInfo) -> tuple[str, str | None, bool]:
        key = (proc.pid, proc.create_time)
        cached = self._ident.get(key)
        if cached is not None:
            return cached
        name = proc.name.lower()
        protected = is_protected(proc, self.windows_dir)
        sha = None
        if not protected and proc.exe and self.rules.needs_hash:
            sha = self.hasher.sha256(proc.exe)
        self._ident[key] = (name, sha, protected)
        return self._ident[key]

    def _explain(self, now: float, app: str, verdict: AppVerdict) -> None:
        last = self._last_notice.get(app)
        if last is not None and 0 <= now - last < self.notice_window:
            return
        self._last_notice[app] = now
        self._emit(now, "blocked_app", app)
        if self.notices and verdict.code:
            try:
                self.notices(AppBlockNotice(app, verdict.message, verdict.set_by, verdict.code))
            except Exception as exc:  # noqa: BLE001
                log.warning("báo tray lỗi: %s", type(exc).__name__)

    # --- main entry ---------------------------------------------------------------------
    def scan(
        self, blocked_groups: Mapping[str, Any] | None = None, *, enforce: bool = True
    ) -> ScanReport:
        """One pass. `enforce=False` while the parent paused control (F4-6/D-002): only record."""
        now = self.clock()
        report = ScanReport()
        own = {os.getpid(), *self.protected_pids()}
        seen: dict[str, set[tuple[int, float]]] = {}
        alive: set[tuple[int, float]] = set()
        for proc in self.processes.list():
            if proc.session_id == 0 or proc.pid in own:
                continue
            key = (proc.pid, proc.create_time)
            alive.add(key)
            name, sha, protected = self._identify(proc)
            if protected:
                continue
            verdict = self.rules.decide(name, sha, blocked_groups) if enforce else ALLOWED
            if verdict.action is AppAction.BLOCK:
                report.blocked.append((name, verdict))
                if not self.processes.kill(proc.pid, proc.create_time):
                    report.kill_failed.append(name)
                    log.warning("không đóng được một ứng dụng bị chặn")  # no names in logs
                self._explain(now, name, verdict)
                continue
            seen.setdefault(name, set()).add(key)

        for name, keys in seen.items():
            if name not in self._running:
                self._running[name] = _Running(now, set())
                report.started.append(name)
                self._emit(now, "app_start", name)
            self._running[name].keys = keys
        for name in [n for n in self._running if n not in seen]:
            run = self._running.pop(name)
            seconds = max(0, round(now - run.since))
            report.stopped.append((name, seconds))
            self._emit(now, "app_stop", name, seconds)
        self._ident = {k: v for k, v in self._ident.items() if k in alive}
        return report

    def running_apps(self) -> list[str]:
        return sorted(self._running)
