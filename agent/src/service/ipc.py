"""Local IPC between the service and the tray (D-004): HTTP on 127.0.0.1 + a random token.

The service writes ``ipc.json`` ``{"port", "token"}`` into its data folder (only SYSTEM and
administrators write there, standard users can read — `storage.paths`). The tray reads it and
sends ``Authorization: Bearer <token>`` on every call. The tray can only **read** the child's own
state and **ask** (NT3, NT5); it can never change a rule.

Endpoints (PROTOCOL "IPC Tray ↔ Service"):

* ``GET /state?after=<seq>`` — remaining time, lock + reason + who set it (NT4), grace, pause,
  offline status, and the tray notices newer than ``seq`` (lock explanations, closed apps,
  blocked sites, warnings, parent answers).
* ``GET /today`` — today's usage, group budgets, today's 48 schedule slots, recent requests.
* ``POST /tray/heartbeat {"idle_sec", "foreground"}`` — the tray is alive and visible (F5-9),
  plus the input idle time and the foreground app name the service cannot see from session 0
  (D-024). Never stored on disk.
* ``POST /request {"kind", "subject", "reason_code"}`` — forwarded to the server (NT3, D-007).
* ``POST /uninstall {"password"}`` — `service.uninstall.UninstallGuard` (F4-5, D-015).
* ``POST /child-view-link {}`` — one-time link to the child-view web page (D-009, NT5).

Hardening: loopback only, ``Host`` must be ``127.0.0.1:<port>`` (DNS rebinding), requests with an
``Origin`` header are refused (a web page cannot talk to the service), JSON bodies ≤ 4 KB,
nothing about a request body is logged (NT2).
"""

from __future__ import annotations

import dataclasses
import functools
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from engine.quota import DAILY_BUCKET, is_exempt_from_daily, match_group
from engine.schedule import normalize, slot_of
from engine.timekeeper import local_datetime
from storage.store import new_event

log = logging.getLogger(__name__)

IPC_FILE = "ipc.json"
LOOPBACK = "127.0.0.1"
MAX_BODY = 4096
MAX_DRAIN = 64 * 1024  # an oversized body is read and dropped (a reset would hide the 413)
NOTICE_KEEP = 50
RECENT_KEEP = 10
BEAT_FRESH_SEC = 15.0  # idle/foreground older than this is ignored (→ time counted, D-024)
IDLE_SLACK_SEC = 3.0
MAX_APP_NAME = 128
REQUEST_KINDS = ("more_time", "wrong_block")
REASON_CODES = ("homework", "almost_done", "wrong_block", "other")  # D-007, = server
OFFLINE_AFTER_SEC = 5 * 60
ACTIVE_IDLE_LIMIT_SEC = 5 * 60
MAX_TRACKED_SUBJECTS = 64
EMERGENCY_ALLOWLIST_PATH = (
    Path(__file__).resolve().parents[1] / "dns_proxy" / "data" / "emergency_allowlist.txt"
)
HISTORY_CACHE_TTL_SEC = 5.0


@functools.lru_cache(maxsize=4)
def _load_emergency_domains_cached(path: Path) -> tuple[str, ...]:
    """Read NT6 always-allowed emergency/school domains once per path."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ()
    domains: list[str] = []
    for raw in lines:
        cleaned = raw.split("#", 1)[0].strip().lower().rstrip(".")
        if cleaned and cleaned not in domains:
            domains.append(cleaned)
    return tuple(domains)


def load_emergency_domains(path: Path = EMERGENCY_ALLOWLIST_PATH) -> list[str]:
    """Load NT6 always-allowed emergency/school domains from the bundled allowlist."""
    return list(_load_emergency_domains_cached(path))


NOTICE_KINDS = {
    "LockNotice": "lock",
    "AppBlockNotice": "app_block",
    "BlockNotice": "domain_block",
    "LimitWarning": "warning",
    "CommandNotice": "command",
}


class IpcError(Exception):
    def __init__(self, status: int, code: str, message: str = "") -> None:
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


def clean_app_name(value: Any) -> str | None:
    """NT2: a file name such as ``game.exe`` — never a path or a window title."""
    if not isinstance(value, str):
        return None
    name = value.strip().lower()
    if not name or len(name) > MAX_APP_NAME or not name.endswith(".exe"):
        return None
    if any(c in name for c in '/\\:*?"<>|') or any(ord(c) < 32 for c in name):
        return None
    return name


def notice_to_dict(notice: Any) -> dict[str, Any] | None:
    kind = NOTICE_KINDS.get(type(notice).__name__)
    if kind is None or not dataclasses.is_dataclass(notice):
        return None
    data = dataclasses.asdict(notice)
    data["kind"] = kind
    return data


@dataclasses.dataclass(frozen=True)
class TrayBeat:
    at: float  # monotonic
    idle_sec: float
    foreground: str | None


class TrayLink:
    """What the runtime and the IPC handlers share: notices for the tray, the tray's heartbeat
    (F5-9, D-024), recently blocked subjects and the child's recent requests (NT3)."""

    def __init__(
        self,
        monotonic: Callable[[], float] = time.monotonic,
        fresh_sec: float = BEAT_FRESH_SEC,
    ) -> None:
        self._mono = monotonic
        self.fresh_sec = fresh_sec
        self._lock = threading.Lock()
        self._notices: deque[tuple[int, dict[str, Any]]] = deque(maxlen=NOTICE_KEEP)
        self._seq = 0
        self._beat: TrayBeat | None = None
        self._blocked: deque[str] = deque(maxlen=RECENT_KEEP)
        self._requests: deque[dict[str, Any]] = deque(maxlen=RECENT_KEEP)
        self._app_seconds: dict[str, float] = {}
        self._domain_hits: dict[str, int] = {}
        self._activity_day: str = date.today().isoformat()
        self._audit_events: deque[dict[str, Any]] = deque(maxlen=RECENT_KEEP)

    # --- notices (runtime → tray) ---------------------------------------------------------
    def push(self, notice: Any) -> None:
        data = notice_to_dict(notice)
        if data is None:
            log.warning("bỏ qua thông báo tray không rõ loại: %s", type(notice).__name__)
            return
        with self._lock:
            self._seq += 1
            data["seq"] = self._seq
            self._notices.append((self._seq, data))
            subject = data.get("app") if data["kind"] == "app_block" else data.get("domain")
            if data["kind"] in ("app_block", "domain_block") and isinstance(subject, str):
                if subject in self._blocked:
                    self._blocked.remove(subject)
                self._blocked.appendleft(subject)
                if data["kind"] == "domain_block":
                    self._bump_domain_unlocked(subject)
            if data["kind"] == "command":
                ctype = str(data.get("type") or "")
                args = data.get("args") or {}
                if ctype == "request_answered":
                    self._answer(args)
                self._audit_events.appendleft(
                    {
                        "ts": datetime.now().strftime("%d/%m %H:%M"),
                        "actor_name": str(args.get("set_by") or "Bố mẹ"),
                        "action": ctype,
                        "summary": self._command_summary(ctype, args),
                        "old_value": "",
                        "new_value": str(args.get("status") or args.get("minutes") or ""),
                    }
                )

    def notices_after(self, seq: int) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            return [n for s, n in self._notices if s > seq], self._seq

    @property
    def recent_blocked(self) -> list[str]:
        with self._lock:
            return list(self._blocked)

    # --- heartbeat (tray → service) -------------------------------------------------------
    def heartbeat(self, idle_sec: float, foreground: str | None) -> None:
        """D-024 cross-check: idle can only grow as fast as time passes (a tray reporting a sudden
        long idle to stop the counter gets the elapsed time, not its claim)."""
        now = self._mono()
        today = date.today().isoformat()
        with self._lock:
            if today != self._activity_day:
                self._activity_day = today
                self._app_seconds.clear()
                self._domain_hits.clear()
            prev = self._beat
            ceiling = IDLE_SLACK_SEC
            if prev is not None and now - prev.at <= self.fresh_sec:
                elapsed = max(0.0, now - prev.at)
                ceiling = prev.idle_sec + elapsed + IDLE_SLACK_SEC
                if (
                    prev.foreground
                    and prev.idle_sec <= ACTIVE_IDLE_LIMIT_SEC
                    and (
                        prev.foreground in self._app_seconds
                        or len(self._app_seconds) < MAX_TRACKED_SUBJECTS
                    )
                ):
                    self._app_seconds[prev.foreground] = (
                        self._app_seconds.get(prev.foreground, 0.0) + elapsed
                    )
            self._beat = TrayBeat(now, min(max(0.0, idle_sec), ceiling), foreground)

    def _bump_domain_unlocked(self, domain: str) -> None:
        today = date.today().isoformat()
        if today != self._activity_day:
            self._activity_day = today
            self._app_seconds.clear()
            self._domain_hits.clear()
        clean = domain.strip().lower().rstrip(".")
        if clean and (clean in self._domain_hits or len(self._domain_hits) < MAX_TRACKED_SUBJECTS):
            self._domain_hits[clean] = self._domain_hits.get(clean, 0) + 1

    def record_domain(self, domain: str) -> None:
        """Record a second-level domain hit for today's NT5 summary (in-memory only)."""
        with self._lock:
            self._bump_domain_unlocked(domain)

    @staticmethod
    def _command_summary(ctype: str, args: Mapping[str, Any]) -> str:
        if ctype == "request_answered":
            st = "đồng ý" if args.get("status") == "approved" else "từ chối"
            mins = args.get("minutes")
            return f"Phản hồi yêu cầu ({st}{f' +{mins} phút' if mins else ''})"
        if ctype == "add_minutes":
            return f"Cộng thêm {args.get('minutes', 0)} phút sử dụng"
        if ctype == "lock_now":
            return "Khóa máy ngay"
        if ctype == "unlock":
            return "Mở khóa máy"
        return f"Lệnh từ bố mẹ: {ctype}"

    def app_seconds_snapshot(self) -> dict[str, float]:
        with self._lock:
            return dict(self._app_seconds)

    def domain_hits_snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._domain_hits)

    @property
    def audit_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(e) for e in self._audit_events]

    def _fresh(self) -> TrayBeat | None:
        beat = self._beat
        if beat is None or self._mono() - beat.at > self.fresh_sec:
            return None
        return beat

    def idle_sec(self) -> float | None:
        """`WindowsActivityProbe(idle_source=…)`: None (= counted) when the tray is silent."""
        beat = self._fresh()
        return beat.idle_sec if beat else None

    def foreground_app(self) -> str | None:
        beat = self._fresh()
        return beat.foreground if beat else None

    def beat_age(self) -> float | None:
        """Seconds since the tray last said it is visible (F5-9); None = never."""
        beat = self._beat
        return None if beat is None else self._mono() - beat.at

    # --- requests (NT3) -------------------------------------------------------------------
    def add_request(self, item: dict[str, Any]) -> None:
        with self._lock:
            self._requests.appendleft(item)

    @property
    def requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._requests]

    def _answer(self, args: Mapping[str, Any]) -> None:
        rid, status = args.get("request_id"), args.get("status")
        for item in self._requests:
            if item.get("id") == rid and status in ("approved", "denied"):
                item["status"] = status
                for key in ("minutes", "response", "set_by"):
                    if key in args:
                        item[key] = args[key]


# --- views --------------------------------------------------------------------------------


def _reason(reason: Any) -> dict[str, Any] | None:
    if reason is None:
        return None
    return {
        "code": reason.code,
        "message": reason.message,
        "set_by": reason.set_by,
        "until": reason.until,
    }


class IpcViews:
    """Builds the JSON the tray reads from the runtime's last decision (no new data, NT2)."""

    def __init__(self, runtime: Any, link: TrayLink) -> None:
        self.runtime, self.link = runtime, link
        self._history_cache: tuple[float, str, int | None, list[dict[str, Any]]] | None = None

    def _policy(self) -> Any:
        return self.runtime.policies.current

    def state(self, after: int = 0) -> dict[str, Any]:
        rt = self.runtime
        now = rt.timekeeper.now()
        policy = self._policy()
        decision = rt.decision
        notices, seq = self.link.notices_after(after)
        last_contact = rt.store.agent_state().last_contact
        ago = None if last_contact is None else max(0.0, now - last_contact)
        out: dict[str, Any] = {
            "now": now,
            "enrolled": policy is not None,
            "policy_version": policy.version if policy else None,
            "set_by": policy.set_by if policy else None,
            "lock": False,
            "lock_reason": None,
            "remaining_sec": None,
            "remaining_reason": None,
            "grace": [],
            "paused": None,
            "last_contact_ago_sec": ago,
            "offline": ago is None or ago > OFFLINE_AFTER_SEC,
            "notices": notices,
            "notice_seq": seq,
        }
        if decision is not None:
            out.update(
                lock=decision.lock,
                lock_reason=_reason(decision.lock_reason),
                remaining_sec=decision.remaining_sec,
                remaining_reason=_reason(decision.remaining_reason),
                grace=[
                    {
                        "key": g.key,
                        "ends_in_sec": max(0.0, g.ends_at - now),
                        "reason": _reason(g.reason),
                    }
                    for g in decision.grace
                ],
                paused=_reason(decision.paused),
            )
        return out

    def today(self) -> dict[str, Any]:
        rt = self.runtime
        now = rt.timekeeper.now()
        policy = self._policy()
        body: Mapping[str, Any] = policy.body if policy else {}
        tz = body.get("timezone") if isinstance(body.get("timezone"), str) else None
        local = local_datetime(now, tz)
        day = local.strftime("%Y-%m-%d")
        usage = rt.store.usage(day)
        decision = rt.decision
        schedule = normalize(body.get("schedule")) if policy else ()
        day_idx, slot = slot_of(local)
        groups = []
        for g in body.get("app_groups") or []:
            if not isinstance(g, Mapping) or not isinstance(g.get("id"), str):
                continue
            budget = g.get("budget_min")
            entry: dict[str, Any] = {
                "id": g["id"],
                "used_sec": usage.get(g["id"], 0.0),
                "budget_min": budget if isinstance(budget, int) else None,
            }
            if is_exempt_from_daily(body, g["id"]):
                entry["exempt_from_daily"] = True
            groups.append(entry)
        st = rt.store.agent_state()
        return {
            "day": day,
            "used_sec": usage.get(DAILY_BUCKET, 0.0),
            "limit_sec": decision.daily.limit_sec if decision and decision.daily else None,
            "bonus_sec": st.bonus_sec if st.bonus_day == day else 0.0,
            "groups": groups,
            "schedule": schedule[day_idx] if schedule else None,
            "slot": slot,
            "requests": self.link.requests,
            "recent_blocked": self.link.recent_blocked,
            "history": self._cached_history(body, day, policy.version if policy else None),
            "top_apps": self._build_top_apps(body),
            "top_domains": self._build_top_domains(),
            "audit_logs": self._build_audit_logs(),
            "emergency_domains": load_emergency_domains(),
        }

    def _cached_history(
        self, body: Mapping[str, Any], today_day: str, policy_version: int | None
    ) -> list[dict[str, Any]]:
        """Cache the 30-day SQLite history summary for 5 s to avoid repeated full scans."""
        now_mono = time.monotonic()
        cached = self._history_cache
        if (
            cached is not None
            and (now_mono - cached[0]) < HISTORY_CACHE_TTL_SEC
            and cached[1] == today_day
            and cached[2] == policy_version
        ):
            return list(cached[3])
        rows = self._build_history(body, today_day)
        self._history_cache = (now_mono, today_day, policy_version, rows)
        return list(rows)

    def _build_history(self, body: Mapping[str, Any], today_day: str) -> list[dict[str, Any]]:
        raw_hist = self.runtime.store.usage_history(30)
        if today_day not in raw_hist:
            today_usage = self.runtime.store.usage(today_day)
            if today_usage:
                raw_hist[today_day] = today_usage
        quota = body.get("quota") if isinstance(body.get("quota"), Mapping) else {}
        wd_min = int(quota.get("weekday_min") or 90)
        we_min = int(quota.get("weekend_min") or 120)
        out: list[dict[str, Any]] = []
        for day_key in sorted(raw_hist):
            buckets = raw_hist[day_key]
            try:
                d_obj = date.fromisoformat(day_key)
                q_min = we_min if d_obj.weekday() >= 5 else wd_min
            except ValueError:
                q_min = wd_min
            daily_sec = float(buckets.get(DAILY_BUCKET, 0.0))
            study_sec = float(buckets.get("study", 0.0))
            games_sec = float(buckets.get("games", 0.0))
            # When study is exempt, daily_sec already excludes study; otherwise subtract study.
            if is_exempt_from_daily(body, "study"):
                other_sec = max(0.0, daily_sec - games_sec)
            else:
                other_sec = max(0.0, daily_sec - study_sec - games_sec)
            out.append(
                {
                    "day": day_key,
                    "study_min": round(study_sec / 60),
                    "entertainment_min": round(games_sec / 60),
                    "other_min": round(other_sec / 60),
                    "quota_min": q_min,
                }
            )
        return out

    def _build_top_apps(self, body: Mapping[str, Any]) -> list[dict[str, Any]]:
        totals = self.link.app_seconds_snapshot()
        for ev in self.runtime.store.pending_events(200):
            if ev.get("type") == "app_stop":
                subj = str(ev.get("subject") or "").lower()
                dur = float(ev.get("duration_sec") or 0)
                if subj and dur > 0:
                    totals[subj] = max(totals.get(subj, 0.0), dur)
        ranked = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)[:8]
        out: list[dict[str, Any]] = []
        for name, sec in ranked:
            grp = match_group(body, name, None)
            cat = "Học tập" if grp == "study" else ("Trò chơi" if grp == "games" else "Ứng dụng")
            out.append({"name": name, "minutes": max(1, round(sec / 60)), "category": cat})
        return out

    def _build_top_domains(self) -> list[dict[str, Any]]:
        hits = self.link.domain_hits_snapshot()
        for ev in self.runtime.store.pending_events(200):
            if ev.get("type") in ("domain_query", "blocked_domain"):
                subj = str(ev.get("subject") or "").lower()
                if subj:
                    hits[subj] = hits.get(subj, 0) + 1
        ranked = sorted(hits.items(), key=lambda kv: kv[1], reverse=True)[:8]
        return [
            {"name": dom, "minutes": count, "category": "Lượt truy cập"} for dom, count in ranked
        ]

    def _build_audit_logs(self) -> list[dict[str, Any]]:
        logs: list[dict[str, Any]] = list(self.link.audit_events)
        for cached in self.runtime.store.cached_policies():
            try:
                doc = cached.document()
            except ValueError:
                continue
            actor = str(doc.get("set_by") or "Bố mẹ")
            body = doc.get("body") if isinstance(doc.get("body"), Mapping) else {}
            quota = body.get("quota") if isinstance(body.get("quota"), Mapping) else {}
            wd, we = quota.get("weekday_min"), quota.get("weekend_min")
            ts_str = datetime.fromtimestamp(cached.received_at).strftime("%d/%m %H:%M")
            logs.append(
                {
                    "ts": ts_str,
                    "actor_name": actor,
                    "action": "policy_update",
                    "summary": f"Cập nhật chính sách v{cached.version}",
                    "old_value": f"v{cached.version - 1}" if cached.version > 1 else "Mặc định",
                    "new_value": f"T2–T6: {wd}p · T7–CN: {we}p"
                    if wd is not None
                    else f"v{cached.version}",
                }
            )
        return logs[:10]

    def foreground_group(self) -> str | None:
        """The app group of the window in use (F1-6), by file name, from the tray's heartbeat."""
        policy = self._policy()
        name = self.link.foreground_app()
        if policy is None or name is None:
            return None
        return match_group(policy.body, name, None)


# --- HTTP server --------------------------------------------------------------------------

RequestSender = Callable[[dict[str, Any]], int]  # → server request_id; raises when offline
UninstallCheckFn = Callable[[str], Any]  # → service.uninstall.UninstallCheck
ChildViewLinker = Callable[[], dict[str, Any]]  # → {"url", "ttl_seconds"}; raises when offline


class IpcServer:
    def __init__(
        self,
        views: IpcViews,
        *,
        token: str | None = None,
        port: int = 0,
        send_request: RequestSender | None = None,
        uninstall: UninstallCheckFn | None = None,
        child_view_link: ChildViewLinker | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.views, self.link = views, views.link
        self.token = token or secrets.token_urlsafe(32)
        self.send_request, self.uninstall = send_request, uninstall
        self.child_view_link = child_view_link
        self._clock = clock
        self._httpd = ThreadingHTTPServer((LOOPBACK, port), _make_handler(self))
        self._httpd.daemon_threads = True
        self._thread: threading.Thread | None = None
        self._file: Path | None = None

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    def write_file(self, folder: Path) -> Path:
        """Atomically write ``ipc.json`` (the folder ACL lets users read, not write)."""
        path = folder / IPC_FILE
        tmp = folder / (IPC_FILE + ".tmp")
        tmp.write_text(json.dumps({"port": self.port, "token": self.token}), encoding="utf-8")
        os.replace(tmp, path)
        self._file = path
        return path

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2}, name="ogk-ipc"
        )
        self._thread.daemon = True
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(5)
        if self._file is not None:
            self._file.unlink(missing_ok=True)

    # --- routes ---------------------------------------------------------------------------
    def handle(self, method: str, path: str, query: str, body: Any) -> tuple[int, Any]:
        if method == "GET" and path == "/state":
            after = parse_qs(query).get("after", ["0"])[0]
            return 200, self.views.state(int(after) if after.isdigit() else 0)
        if method == "GET" and path == "/today":
            return 200, self.views.today()
        if method == "POST" and path == "/tray/heartbeat":
            return 200, self._heartbeat(body)
        if method == "POST" and path == "/request":
            return 201, self._request(body)
        if method == "POST" and path == "/uninstall":
            return 200, self._uninstall(body)
        if method == "POST" and path == "/child-view-link":
            return 200, self._child_view_link(body)
        raise IpcError(404, "not_found")

    @staticmethod
    def _object(body: Any, allowed: set[str]) -> dict[str, Any]:
        if not isinstance(body, dict) or not set(body) <= allowed:
            raise IpcError(422, "invalid_body")
        return body

    def _heartbeat(self, body: Any) -> dict[str, Any]:
        data = self._object(body, {"idle_sec", "foreground"})
        idle = data.get("idle_sec")
        if isinstance(idle, bool) or not isinstance(idle, int | float) or idle < 0:
            raise IpcError(422, "invalid_idle")
        fg = data.get("foreground")
        self.link.heartbeat(float(idle), clean_app_name(fg) if fg is not None else None)
        return {"ok": True}

    def _request(self, body: Any) -> dict[str, Any]:
        data = self._object(body, {"kind", "subject", "reason_code"})
        kind, subject, reason = data.get("kind"), data.get("subject"), data.get("reason_code")
        if kind not in REQUEST_KINDS or reason not in REASON_CODES:
            raise IpcError(422, "invalid_request")
        if kind == "more_time":
            subject = None
        elif subject not in self.link.recent_blocked:  # D-007: only what was really blocked
            raise IpcError(422, "unknown_subject", "Em chỉ báo được trang/ứng dụng vừa bị chặn.")
        payload = {"kind": kind, "subject": subject, "reason_code": reason}
        if self.send_request is None:
            raise IpcError(503, "offline", "Máy chưa kết nối với bố mẹ. Em thử lại sau nhé.")
        try:
            request_id = self.send_request(payload)
        except Exception as exc:  # noqa: BLE001 — offline / server error: the child retries
            log.warning("gửi yêu cầu lỗi: %s", type(exc).__name__)
            raise IpcError(503, "offline", "Chưa gửi được cho bố mẹ. Em thử lại sau nhé.") from None
        item = {**payload, "id": request_id, "status": "pending", "created_at": self._clock()}
        self.link.add_request(item)
        return dict(item)

    def _uninstall(self, body: Any) -> dict[str, Any]:
        data = self._object(body, {"password"})
        if self.uninstall is None:
            raise IpcError(503, "not_available")
        result = self.uninstall(data.get("password"))  # type-checked by UninstallGuard
        return {"ok": result.ok, "code": result.code, "message": result.message}

    def _child_view_link(self, body: Any) -> dict[str, Any]:
        """D-009: one-time link to the child-view web page ("Xem cả tuần")."""
        self._object(body, set())
        offline = "Chưa kết nối được với máy chủ. Em thử lại sau nhé."
        if self.child_view_link is None:
            raise IpcError(503, "offline", offline)
        try:
            return self.child_view_link()
        except Exception as exc:  # noqa: BLE001 — offline / server error: the child retries
            log.warning("xin link child-view lỗi: %s", type(exc).__name__)
            raise IpcError(503, "offline", offline) from None


def _make_handler(server: IpcServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # one request per connection (Connection: close)
        timeout = 5
        _body_read = False
        server_version = "OGK-IPC"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 — NT2: no logs
            return

        def _send(self, status: int, payload: Any) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _guard(self) -> None:
            if self.client_address[0] != LOOPBACK:
                raise IpcError(403, "forbidden")
            if self.headers.get("Host") != f"{LOOPBACK}:{server.port}":
                raise IpcError(403, "bad_host")
            if self.headers.get("Origin") is not None:
                raise IpcError(403, "forbidden")  # a web page must not reach the service
            auth = self.headers.get("Authorization", "")
            expected = f"Bearer {server.token}"
            if not hmac.compare_digest(auth.encode(), expected.encode()):
                raise IpcError(401, "unauthorized")

        def _body(self) -> Any:
            length = self.headers.get("Content-Length")
            if length is None or not length.isdigit():
                raise IpcError(411, "length_required")
            if int(length) > MAX_BODY:
                raise IpcError(413, "too_large")
            raw = self.rfile.read(int(length))
            self._body_read = True
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip()
            if ctype != "application/json":
                raise IpcError(415, "json_only")
            try:
                return json.loads(raw or b"null")
            except (ValueError, UnicodeDecodeError):
                raise IpcError(400, "bad_json") from None

        def _drain(self) -> None:
            length = self.headers.get("Content-Length") or ""
            if not self._body_read and length.isdigit() and int(length) <= MAX_DRAIN:
                self.rfile.read(int(length))

        def _dispatch(self, method: str) -> None:
            self.close_connection = True
            try:
                self._guard()
                body = self._body() if method == "POST" else None
                parts = urlsplit(self.path)
                status, payload = server.handle(method, parts.path, parts.query, body)
            except IpcError as exc:
                if method == "POST":
                    self._drain()
                status, payload = exc.status, {"error": exc.code}
                if exc.message:
                    payload["message"] = exc.message
            except Exception as exc:  # noqa: BLE001
                log.warning("IPC lỗi: %s", type(exc).__name__)
                status, payload = 500, {"error": "internal"}
            self._send(status, payload)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

    return Handler


def read_ipc_file(folder: Path) -> tuple[int, str]:
    data = json.loads((folder / IPC_FILE).read_text(encoding="utf-8"))
    port, token = data.get("port"), data.get("token")
    if not isinstance(port, int) or not isinstance(token, str) or not token:
        raise ValueError("ipc.json không hợp lệ")
    return port, token


def request_sender(
    api: Any, store: Any, policy: Callable[[], Any], now: Callable[[], float]
) -> RequestSender:
    """Forward a child request to the server (``POST /api/v1/requests``); a new request is also
    an ``unlock_request`` event (F3-1, subject = kind) for the parent's report."""

    def send(payload: dict[str, Any]) -> int:
        reply = api.request("POST", "/api/v1/requests", json=payload)
        if reply.get("created", True):
            current = policy()
            store.enqueue_event(
                new_event(
                    now(),
                    "unlock_request",
                    payload["kind"],
                    0,
                    current.policy_id if current else None,
                )
            )
        return int(reply["request_id"])

    return send


_LINK_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")


def child_view_linker(api: Any) -> ChildViewLinker:
    """Ask the server for a one-time child-view link (``POST /api/v1/child-view-link``) and join
    its path to the pinned server address. Only a ``/cv/<token>`` path is accepted, so the tray
    can never be sent to another site (D-009)."""

    def get() -> dict[str, Any]:
        reply = api.request("POST", "/api/v1/child-view-link", json={})
        path = str(reply.get("path") or "")
        token = path.removeprefix("/cv/")
        if token == path or not _LINK_TOKEN_RE.fullmatch(token):
            raise ValueError("link child-view không hợp lệ")
        base = str(api.credentials.server_url).rstrip("/")
        return {"url": f"{base}/cv/{token}", "ttl_seconds": int(reply.get("ttl_seconds") or 0)}

    return get
