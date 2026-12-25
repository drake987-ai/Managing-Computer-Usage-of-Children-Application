"""`HttpServiceClient` — the tray's real link to the OGK service (D-004).

Reads ``ipc.json`` (port + token) from the service data folder, talks HTTP to 127.0.0.1 and maps
``GET /state`` + ``GET /today`` onto the `AgentSnapshot` the UI already renders. The tray only
reads and asks (NT3); it never changes a rule. No Qt import here (D-014).

Tray-only timers (20-20-20 eye rest) and "I've read it" dismissals stay local to the tray.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import date, datetime
from pathlib import Path
from typing import Any

import httpx

from tray_ui.models import (
    REASON_CODES,
    AgentSnapshot,
    AppGroupBudget,
    AuditEntry,
    BlockNotice,
    ChildRequestItem,
    DailyStat,
    EmergencyResource,
    UsageRankItem,
    answer_text,
    compute_warning_stage,
    normalize_subject,
)

IPC_FILE = "ipc.json"  # = service.ipc.IPC_FILE (the tray does not import the service)
TIMEOUT_SEC = 3.0
EYE_REST_SEC = 20 * 60
STUDY_BREAK_INTERVAL_MIN = 45
NO_LIMIT_SEC = 24 * 3600
_WEEKDAYS_VI = ("T2", "T3", "T4", "T5", "T6", "T7", "CN")

_EMERGENCY_DOMAIN_LABELS: dict[str, tuple[str, str]] = {
    "tongdai111.vn": ("Cổng Tổng đài 111", "Thông tin hỗ trợ và bảo vệ trẻ em quốc gia."),
    "molisa.gov.vn": ("Bộ LĐ-TB&XH", "Cơ quan bảo vệ trẻ em — luôn được phép truy cập."),
    "bocongan.gov.vn": ("Cổng Bộ Công an", "Thông tin an toàn và hỗ trợ khẩn cấp."),
    "moh.gov.vn": ("Bộ Y tế", "Thông tin y tế, sức khỏe cộng đồng."),
    "moet.gov.vn": ("Bộ Giáo dục & Đào tạo", "Cổng thông tin giáo dục quốc gia (NT6)."),
    "vnedu.vn": ("Sổ liên lạc điện tử vnEdu", "Tra cứu bài tập và thông báo trường học (NT6)."),
    "truonghoc.example": (
        "Cổng trường học (Demo)",
        "Tài nguyên học tập nhà trường — miễn chặn (NT6).",
    ),
}

GROUP_LABELS = {
    "study": ("Học tập", "#22C55E"),
    "games": ("Trò chơi", "#F97316"),
    "social": ("Mạng xã hội", "#A855F7"),
    "video": ("Video", "#EF4444"),
}
DEFAULT_GROUP = ("Nhóm khác", "#3B82F6")

# NT6: always reachable, whatever the rules say.
EMERGENCY_RESOURCES = [
    EmergencyResource(
        title="Tổng đài Quốc gia Bảo vệ Trẻ em",
        value="111",
        kind="hotline",
        description="Miễn phí 24/7 — luôn được gọi khi cần giúp đỡ.",
    ),
    EmergencyResource(
        title="Công an · Cứu hỏa · Cấp cứu",
        value="113 / 114 / 115",
        kind="hotline",
        description="Không bao giờ bị chặn.",
    ),
]


class ServiceUnavailableError(RuntimeError):
    """The service is not running or refused the call; `str()` is a child-friendly sentence."""


def _hhmm(ts: float | None) -> str:
    return "" if ts is None else datetime.fromtimestamp(ts).strftime("%H:%M")


def _request_item(raw: dict[str, Any]) -> ChildRequestItem:
    status = str(raw.get("status") or "pending")
    response = None
    if status != "pending":  # NT3: every request gets a visible answer
        title, text = answer_text(
            status, raw.get("minutes"), raw.get("response"), raw.get("set_by"), str(raw.get("kind"))
        )
        response = f"{title} {text}"
    return ChildRequestItem(
        id=int(raw.get("id") or 0),
        kind=str(raw.get("kind")),
        subject=raw.get("subject"),
        reason_code=str(raw.get("reason_code") or "other"),
        status=status,
        response=response,
        created_at=f"Hôm nay {_hhmm(raw.get('created_at'))}",
    )


class HttpServiceClient:
    """Implements `tray_ui.ipc_client.ServiceClient` over the service's local HTTP API."""

    def __init__(
        self,
        data_dir: Path,
        *,
        transport: httpx.BaseTransport | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.data_dir = data_dir
        self._transport = transport
        self._mono = monotonic
        self._http: httpx.Client | None = None
        self._notice_seq = 0
        self._block_seq = 0
        self._latest_block: BlockNotice | None = None
        self._lock_notice: dict[str, Any] | None = None
        self._eye_rest_sec = EYE_REST_SEC
        self._eye_rest_started = monotonic()
        self._eye_rest_due = False
        self._study_break_ack_min = 0
        self.notices: list[dict[str, Any]] = []  # new notices since the last snapshot

    # --- transport ------------------------------------------------------------------------
    def _connect(self) -> httpx.Client:
        try:
            data = json.loads((self.data_dir / IPC_FILE).read_text(encoding="utf-8"))
            port, token = int(data["port"]), str(data["token"])
        except (OSError, ValueError, KeyError, TypeError):
            raise ServiceUnavailableError("Dịch vụ OpenGuard Kids chưa chạy.") from None
        return httpx.Client(
            base_url=f"http://127.0.0.1:{port}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=httpx.Timeout(TIMEOUT_SEC, connect=1.0),
            transport=self._transport,
            trust_env=False,  # never through a proxy: the IPC stays on this computer
        )

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        for attempt in (0, 1):
            if self._http is None:
                self._http = self._connect()
            try:
                resp = self._http.request(method, path, json=body)
            except httpx.HTTPError:
                resp = None
            if resp is not None and resp.status_code != 401:
                break
            # service restarted (new port/token) → read ipc.json again once
            self.close()
            if attempt == 1:
                raise ServiceUnavailableError("Không liên lạc được với dịch vụ OpenGuard Kids.")
        assert resp is not None
        data = resp.json() if resp.content else {}
        if resp.status_code >= 400:
            message = data.get("message") if isinstance(data, dict) else None
            raise ServiceUnavailableError(message or "Dịch vụ chưa làm được việc này.")
        return data

    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None

    # --- raw endpoints --------------------------------------------------------------------
    def state(self) -> dict[str, Any]:
        data = self._call("GET", f"/state?after={self._notice_seq}")
        self._notice_seq = int(data.get("notice_seq") or self._notice_seq)
        for n in data.get("notices") or []:
            self._take_notice(n)
        return data

    def take_answers(self) -> list[tuple[str, str]]:
        """Parent answers received since the last call → (title, text) toasts (NT3)."""
        out = []
        for n in self.notices:
            if n.get("kind") == "command" and n.get("type") == "request_answered":
                a = n.get("args") or {}
                out.append(
                    answer_text(
                        str(a.get("status")), a.get("minutes"), a.get("response"), a.get("set_by")
                    )
                )
        self.notices.clear()
        return out

    def today(self) -> dict[str, Any]:
        return self._call("GET", "/today")

    def send_heartbeat(self) -> bool:
        """Every 5 s from the tray (F5-9): read idle + foreground file name in *this* session
        (the service in session 0 cannot, D-024) and report them. False if the service is down."""
        from winapi.activity import foreground_app_name, last_input_idle_sec

        try:
            idle = last_input_idle_sec()
        except OSError:
            idle = 0.0  # unknown → "in use" (never gives free time)
        try:
            fg = foreground_app_name()
        except OSError:
            fg = None
        try:
            self.heartbeat(idle, fg)
        except ServiceUnavailableError:
            return False
        return True

    def heartbeat(self, idle_sec: float, foreground: str | None) -> None:
        """F5-9 + D-024: the icon is visible; idle seconds and foreground app *file name*."""
        self._call("POST", "/tray/heartbeat", {"idle_sec": idle_sec, "foreground": foreground})

    def _take_notice(self, n: dict[str, Any]) -> None:
        self.notices.append(n)
        kind = n.get("kind")
        if kind in ("app_block", "domain_block"):
            self._block_seq += 1
            self._latest_block = BlockNotice(
                kind="app" if kind == "app_block" else "domain",
                subject=str(n.get("app") or n.get("domain") or ""),
                reason=str(n.get("message") or ""),
                rule_owner=str(n.get("set_by") or ""),
                policy_id=0,
                timestamp=datetime.now().strftime("%H:%M"),
                event_seq=int(n.get("seq") or self._block_seq),
            )
        elif kind == "lock":
            self._lock_notice = n

    # --- ServiceClient --------------------------------------------------------------------
    def get_snapshot(self) -> AgentSnapshot:
        st, td = self.state(), self.today()
        lock_reason = st.get("lock_reason") or {}
        remaining = st.get("remaining_sec")
        remaining_sec = NO_LIMIT_SEC if remaining is None else int(remaining)
        grace = st.get("grace") or []
        grace_sec = int(min(g["ends_in_sec"] for g in grace)) if grace else 60
        limit = td.get("limit_sec")
        bonus_min = int((td.get("bonus_sec") or 0) // 60)
        quota_min = int(limit // 60) - bonus_min if limit is not None else 0
        groups = []
        study_used_min = 0
        for g in td.get("groups") or []:
            label, color = GROUP_LABELS.get(g["id"], DEFAULT_GROUP)
            used_min = int(g["used_sec"] // 60)
            exempt = bool(g.get("exempt_from_daily"))
            if exempt:
                study_used_min += used_min
            groups.append(
                AppGroupBudget(
                    g["id"],
                    label,
                    used_min,
                    g["budget_min"],
                    color,
                    exempt_from_daily=exempt,
                )
            )
        requests = [_request_item(r) for r in td.get("requests") or []]
        schedule = td.get("schedule") or "0" * 48
        if not self._eye_rest_due and self._mono() - self._eye_rest_started >= self._eye_rest_sec:
            self._eye_rest_due = True
        eye_left = max(0, int(self._eye_rest_sec - (self._mono() - self._eye_rest_started)))
        if study_used_min < self._study_break_ack_min:
            self._study_break_ack_min = 0
        study_break_due = (study_used_min - self._study_break_ack_min) >= STUDY_BREAK_INTERVAL_MIN

        history: list[DailyStat] = []
        for row in td.get("history") or []:
            day_str = str(row.get("day") or "")
            try:
                wd = _WEEKDAYS_VI[date.fromisoformat(day_str).weekday()]
            except ValueError:
                wd = ""
            history.append(
                DailyStat(
                    date_str=day_str,
                    weekday_label=wd,
                    study_min=int(row.get("study_min") or 0),
                    entertainment_min=int(row.get("entertainment_min") or 0),
                    other_min=int(row.get("other_min") or 0),
                    quota_min=int(row.get("quota_min") or quota_min),
                )
            )

        top_apps = [
            UsageRankItem(
                name=str(item.get("name") or ""),
                minutes=int(item.get("minutes") or 0),
                category=str(item.get("category") or "Ứng dụng"),
            )
            for item in td.get("top_apps") or []
            if item.get("name")
        ]
        top_domains = [
            UsageRankItem(
                name=str(item.get("name") or ""),
                minutes=int(item.get("minutes") or 0),
                category=str(item.get("category") or "Lượt truy cập"),
            )
            for item in td.get("top_domains") or []
            if item.get("name")
        ]
        audit_logs = [
            AuditEntry(
                ts=str(item.get("ts") or ""),
                actor_name=str(item.get("actor_name") or "Bố mẹ"),
                action=str(item.get("action") or ""),
                summary=str(item.get("summary") or ""),
                old_value=str(item.get("old_value") or ""),
                new_value=str(item.get("new_value") or ""),
            )
            for item in td.get("audit_logs") or []
        ]
        emergency = list(EMERGENCY_RESOURCES)
        for dom in td.get("emergency_domains") or []:
            d_str = str(dom).strip().lower()
            if not d_str:
                continue
            title, desc = _EMERGENCY_DOMAIN_LABELS.get(
                d_str,
                (f"Trang miễn chặn: {d_str}", "Tài nguyên khẩn cấp/giáo dục luôn mở (NT6)."),
            )
            emergency.append(
                EmergencyResource(title=title, value=d_str, kind="url", description=desc)
            )

        locked = bool(st.get("lock"))
        set_by = str(st.get("set_by") or "")
        return AgentSnapshot(
            child_name="em",
            age_band="",
            parent_name=set_by,
            device_label="Máy tính này",
            policy_version=int(st.get("policy_version") or 0),
            quota_total_min=quota_min,
            quota_used_min=int((td.get("used_sec") or 0) // 60),
            bonus_min=bonus_min,
            remaining_sec=max(0, remaining_sec),
            grace_remaining_sec=grace_sec,
            is_locked=locked,
            lock_reason=str(lock_reason.get("message") or ""),
            lock_owner=str(lock_reason.get("set_by") or ""),
            warning_stage=compute_warning_stage(max(0, remaining_sec), grace_sec, locked),
            today_schedule_slots=[1 if c == "1" else 0 for c in schedule],
            current_slot_index=int(td.get("slot") or 0),
            app_groups=groups,
            daily_history=history,
            top_apps=top_apps,
            top_domains=top_domains,
            requests=requests,
            audit_logs=audit_logs,
            emergency_resources=emergency,
            eye_rest_remaining_sec=eye_left,
            eye_rest_due=self._eye_rest_due,
            study_session_min=study_used_min,
            study_break_due=study_break_due,
            latest_block=self._latest_block,
            recent_blocked_subjects=list(td.get("recent_blocked") or []),
            last_sync_at=_hhmm(
                st["now"] - st["last_contact_ago_sec"]
                if st.get("last_contact_ago_sec") is not None
                else None
            ),
            offline_mode=bool(st.get("offline")),
        )

    def _submit(self, kind: str, subject: str | None, reason_code: str) -> ChildRequestItem:
        if reason_code not in REASON_CODES:
            raise ValueError(f"reason_code không hợp lệ: {reason_code!r}")
        raw = self._call(
            "POST", "/request", {"kind": kind, "subject": subject, "reason_code": reason_code}
        )
        return _request_item(raw)

    def submit_more_time(self, reason_code: str) -> ChildRequestItem:
        return self._submit("more_time", None, reason_code)

    def submit_wrong_block(self, subject: str, reason_code: str) -> ChildRequestItem:
        return self._submit("wrong_block", normalize_subject(subject), reason_code)

    def request_uninstall(self, parent_password: str) -> tuple[bool, str]:
        try:
            data = self._call("POST", "/uninstall", {"password": parent_password})
        except ServiceUnavailableError as exc:
            return False, str(exc)
        return bool(data.get("ok")), str(data.get("message") or "")

    def acknowledge_eye_rest(self) -> None:
        self._eye_rest_due = False
        self._eye_rest_started = self._mono()
        try:
            td = self.today()
            study_min = sum(
                int(g.get("used_sec", 0) // 60)
                for g in td.get("groups") or []
                if g.get("exempt_from_daily")
            )
            self._study_break_ack_min = study_min
        except ServiceUnavailableError:
            pass

    def set_eye_rest_minutes(self, minutes: int) -> None:
        """Update local eye-rest reminder cycle (20/30/45 min) from Tray Settings."""
        self._eye_rest_sec = max(60, int(minutes) * 60)

    def snooze_eye_rest(self, minutes: int = 5) -> None:
        """Defer eye-rest reminder gently by ``minutes`` minutes."""
        self._eye_rest_due = False
        self._eye_rest_started = self._mono() - max(0, self._eye_rest_sec - max(60, minutes * 60))

    def dismiss_block_notice(self) -> None:
        self._latest_block = None

    def week_view_url(self) -> str | None:
        """D-009: one-time child-view link from the service; only an https ``/cv/`` link is
        handed to the browser."""
        data = self._call("POST", "/child-view-link", {})
        url = str(data.get("url") or "") if isinstance(data, dict) else ""
        if not url.startswith("https://") or "/cv/" not in url:
            raise ServiceUnavailableError("Chưa mở được trang xem cả tuần. Em thử lại sau nhé.")
        return url

    def trigger_demo_event(self, action: str) -> None:
        return  # demo actions exist only in MockServiceClient (--demo)
