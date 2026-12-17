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
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from tray_ui.models import (
    REASON_CODES,
    AgentSnapshot,
    AppGroupBudget,
    BlockNotice,
    ChildRequestItem,
    EmergencyResource,
    answer_text,
    compute_warning_stage,
    normalize_subject,
)

IPC_FILE = "ipc.json"  # = service.ipc.IPC_FILE (the tray does not import the service)
TIMEOUT_SEC = 3.0
EYE_REST_SEC = 20 * 60
NO_LIMIT_SEC = 24 * 3600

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
        self._latest_block: BlockNotice | None = None
        self._lock_notice: dict[str, Any] | None = None
        self._eye_rest_started = monotonic()
        self._eye_rest_due = False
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
            self._latest_block = BlockNotice(
                kind="app" if kind == "app_block" else "domain",
                subject=str(n.get("app") or n.get("domain") or ""),
                reason=str(n.get("message") or ""),
                rule_owner=str(n.get("set_by") or ""),
                policy_id=0,
                timestamp=datetime.now().strftime("%H:%M"),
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
        for g in td.get("groups") or []:
            label, color = GROUP_LABELS.get(g["id"], DEFAULT_GROUP)
            groups.append(
                AppGroupBudget(g["id"], label, int(g["used_sec"] // 60), g["budget_min"], color)
            )
        requests = [_request_item(r) for r in td.get("requests") or []]
        schedule = td.get("schedule") or "0" * 48
        if not self._eye_rest_due and self._mono() - self._eye_rest_started >= EYE_REST_SEC:
            self._eye_rest_due = True
        eye_left = max(0, int(EYE_REST_SEC - (self._mono() - self._eye_rest_started)))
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
            requests=requests,
            emergency_resources=list(EMERGENCY_RESOURCES),
            eye_rest_remaining_sec=eye_left,
            eye_rest_due=self._eye_rest_due,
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

    def dismiss_block_notice(self) -> None:
        self._latest_block = None

    def trigger_demo_event(self, action: str) -> None:
        return  # demo actions exist only in MockServiceClient (--demo)
