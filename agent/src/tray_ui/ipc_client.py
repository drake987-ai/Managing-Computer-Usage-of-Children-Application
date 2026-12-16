"""Service IPC boundary: MockServiceClient for standalone UI & NamedPipe stub for Service."""

from __future__ import annotations

import copy
import json
import os
import secrets
import sys
import time
from datetime import date, timedelta
from typing import Protocol

from tray_ui.models import (
    AgentSnapshot,
    AppGroupBudget,
    AuditEntry,
    BlockNotice,
    ChildRequestItem,
    DailyStat,
    EmergencyResource,
    UsageRankItem,
    compute_warning_stage,
    current_hhmm,
)

PIPE_NAME = r"\\.\pipe\OpenGuardKidsAgent"


class ServiceClient(Protocol):
    """Abstraction between Tray UI and OGK Windows Service."""

    def get_snapshot(self) -> AgentSnapshot: ...

    def submit_more_time(
        self, reason_code: str, note: str, requested_min: int = 15
    ) -> ChildRequestItem: ...

    def submit_wrong_block(self, subject: str, note: str) -> ChildRequestItem: ...

    @property
    def demo_uninstall_secret(self) -> str:
        return self._uninstall_secret

    def request_uninstall(self, parent_password: str) -> tuple[bool, str]: ...

    def acknowledge_eye_rest(self) -> None: ...

    def dismiss_block_notice(self) -> None: ...

    def trigger_demo_event(self, action: str) -> None: ...


def _build_30_day_history(today: date) -> list[DailyStat]:
    """Generate deterministic 30-day realistic metadata for weekly/monthly tracker views."""
    weekdays = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"]
    # Realistic pattern of study vs entertainment minutes across 30 days
    study_pattern = [45, 50, 40, 55, 60, 35, 30, 50, 65, 45, 50, 55, 40, 25, 60]
    ent_pattern = [65, 70, 55, 80, 95, 110, 105, 60, 75, 85, 70, 60, 100, 115, 65]
    other_pattern = [15, 10, 15, 10, 15, 20, 15, 10, 15, 10, 15, 10, 15, 10, 12]

    history: list[DailyStat] = []
    for offset in range(29, -1, -1):
        day = today - timedelta(days=offset)
        idx = (29 - offset) % len(study_pattern)
        is_weekend = day.weekday() >= 5
        quota = 120 if is_weekend else 90
        if offset == 0:
            # Today matches initial live state (used 48m out of 90m)
            study, ent, other = 35, 38, 10
        else:
            study = study_pattern[idx]
            ent = ent_pattern[idx]
            other = other_pattern[idx]
        history.append(
            DailyStat(
                date_str=day.strftime("%Y-%m-%d"),
                weekday_label=weekdays[day.weekday()],
                study_min=study,
                entertainment_min=ent,
                other_min=other,
                quota_min=quota,
            )
        )
    return history


def _default_schedule_slots() -> list[int]:
    """Match server default_policy_6_11.json: 07:00-20:30 allowed on weekdays."""
    # Slots 14..40 (07:00 to 20:30) allowed = 1
    return [1 if 14 <= i <= 40 else 0 for i in range(48)]


class MockServiceClient:
    """Standalone in-memory state engine using monotonic time for smooth offline testing."""

    def __init__(
        self,
        initial_remaining_sec: int = 42 * 60,
        uninstall_secret: str | None = None,
    ) -> None:
        self._last_tick = time.monotonic()
        self._next_req_id = 3
        self._base_quota_min = 90
        self._uninstall_secret = (
            uninstall_secret
            or os.environ.get("OGK_DEMO_UNINSTALL_PASSWORD")
            or secrets.token_urlsafe(9)
        )
        today = date.today()
        now_slot = min(47, max(0, (time.localtime().tm_hour * 2) + (time.localtime().tm_min // 30)))

        self._snapshot = AgentSnapshot(
            child_name="Bin",
            age_band="6-11",
            parent_name="Mẹ Lan",
            device_label="Laptop học bài của Bin",
            policy_version=3,
            quota_total_min=self._base_quota_min,
            quota_used_min=48,
            bonus_min=0,
            remaining_sec=initial_remaining_sec,
            grace_remaining_sec=60,
            is_locked=False,
            lock_reason="",
            lock_owner="",
            warning_stage=compute_warning_stage(initial_remaining_sec, 60, False),
            today_schedule_slots=_default_schedule_slots(),
            current_slot_index=now_slot,
            app_groups=[
                AppGroupBudget("study", "Học tập", 35, None, "#22C55E"),
                AppGroupBudget("games", "Trò chơi", 22, 45, "#F97316"),
                AppGroupBudget("other", "Giải trí & Khác", 26, 45, "#3B82F6"),
            ],
            daily_history=_build_30_day_history(today),
            top_apps=[
                UsageRankItem("khanacademy.org (Trình duyệt)", 35, "Học tập"),
                UsageRankItem("Scratch Desktop", 22, "Trò chơi"),
                UsageRankItem("Microsoft Word", 18, "Học tập"),
                UsageRankItem("VLC Media Player", 16, "Giải trí"),
                UsageRankItem("Paint", 10, "Sáng tạo"),
            ],
            top_domains=[
                UsageRankItem("vio.edu.vn", 28, "Giáo dục"),
                UsageRankItem("khanacademy.org", 20, "Giáo dục"),
                UsageRankItem("thieunien.vn", 12, "Giải trí"),
                UsageRankItem("scratch.mit.edu", 11, "Giáo dục"),
                UsageRankItem("truyennho.example", 8, "Giải trí"),
            ],
            requests=[
                ChildRequestItem(
                    id=1,
                    kind="more_time",
                    subject=None,
                    reason_code="homework",
                    note="Em đang làm nốt bài tập Toán trên VioEdu ạ",
                    status="approved",
                    response="Mẹ đồng ý thêm 15 phút nhé, làm xong nhớ nghỉ mắt nha Bin.",
                    created_at="Hôm qua 19:45",
                    responded_at="Hôm qua 19:47",
                ),
                ChildRequestItem(
                    id=2,
                    kind="wrong_block",
                    subject="tinhoc.truonghoc.example",
                    reason_code="wrong_block",
                    note="Đây là trang ôn tập Tin học cô giáo giao bài ạ",
                    status="pending",
                    response=None,
                    created_at="Hôm nay 09:15",
                ),
            ],
            audit_logs=[
                AuditEntry(
                    ts="Hôm nay 08:00",
                    actor_name="Mẹ Lan",
                    action="Cập nhật chính sách v3",
                    summary="Tăng thời gian trò chơi cuối tuần thêm 15 phút",
                    old_value="games: 30 phút",
                    new_value="games: 45 phút",
                ),
                AuditEntry(
                    ts="2 ngày trước 20:10",
                    actor_name="Mẹ Lan",
                    action="Duyệt mở trang web",
                    summary="Thêm vio.edu.vn vào danh sách luôn cho phép",
                    old_value="chưa phân loại",
                    new_value="Giáo dục (luôn mở)",
                ),
                AuditEntry(
                    ts="4 ngày trước 18:30",
                    actor_name="Mẹ Lan",
                    action="Chỉnh lịch tuần",
                    summary="Khóa máy sau 20:30 các ngày đi học",
                    old_value="21:00",
                    new_value="20:30",
                ),
            ],
            emergency_resources=[
                EmergencyResource(
                    title="Tổng đài Quốc gia Bảo vệ Trẻ em",
                    value="111",
                    kind="hotline",
                    description="Miễn phí 24/7 — luôn được gọi khi cần hỗ trợ khẩn cấp.",
                ),
                EmergencyResource(
                    title="Cứu hộ & Cấp cứu khẩn cấp",
                    value="113 / 114 / 115",
                    kind="hotline",
                    description=(
                        "Công an (113), Cứu hỏa (114), Cấp cứu (115) — không bao giờ bị chặn."
                    ),
                ),
                EmergencyResource(
                    title="Cổng thông tin Trường học",
                    value="https://congtruong.edu.vn",
                    kind="url",
                    description=(
                        "Trang học tập nhà trường thuộc danh sách miễn chặn vĩnh viễn (NT6)."
                    ),
                ),
                EmergencyResource(
                    title="Nền tảng học trực tuyến VioEdu",
                    value="https://vio.edu.vn",
                    kind="url",
                    description="Trang học tập được phép truy cập ngay cả khi hết giờ giải trí.",
                ),
            ],
            eye_rest_remaining_sec=20 * 60,
            eye_rest_due=False,
            latest_block=None,
            last_sync_at=current_hhmm(),
            offline_mode=False,
        )

    def _advance_clock(self) -> None:
        now = time.monotonic()
        elapsed = int(now - self._last_tick)
        if elapsed <= 0:
            return
        self._last_tick = now
        snap = self._snapshot

        if not snap.is_locked:
            if snap.remaining_sec > 0:
                snap.remaining_sec = max(0, snap.remaining_sec - elapsed)
                effective_total_sec = snap.effective_quota_min * 60
                snap.quota_used_min = max(0, (effective_total_sec - snap.remaining_sec + 59) // 60)
            elif snap.grace_remaining_sec > 0:
                snap.grace_remaining_sec = max(0, snap.grace_remaining_sec - elapsed)
                if snap.grace_remaining_sec == 0:
                    snap.is_locked = True
                    snap.lock_reason = "Đã hết thời gian sử dụng hôm nay (kể cả 60 giây lưu bài)."
                    snap.lock_owner = snap.parent_name

            if not snap.eye_rest_due:
                snap.eye_rest_remaining_sec = max(0, snap.eye_rest_remaining_sec - elapsed)
                if snap.eye_rest_remaining_sec == 0:
                    snap.eye_rest_due = True

        snap.warning_stage = compute_warning_stage(
            snap.remaining_sec,
            snap.grace_remaining_sec,
            snap.is_locked,
        )

    def get_snapshot(self) -> AgentSnapshot:
        self._advance_clock()
        return copy.deepcopy(self._snapshot)

    def submit_more_time(
        self, reason_code: str, note: str, requested_min: int = 15
    ) -> ChildRequestItem:
        self._advance_clock()
        req = ChildRequestItem(
            id=self._next_req_id,
            kind="more_time",
            subject=f"+{requested_min} phút",
            reason_code=reason_code,
            note=note.strip() or "Em xin thêm thời gian ạ",
            status="pending",
            response=None,
            created_at=f"Hôm nay {current_hhmm()}",
        )
        self._next_req_id += 1
        self._snapshot.requests.insert(0, req)
        return copy.deepcopy(req)

    def submit_wrong_block(self, subject: str, note: str) -> ChildRequestItem:
        self._advance_clock()
        clean_subject = subject.strip() or "trang-hoc-tap.example"
        req = ChildRequestItem(
            id=self._next_req_id,
            kind="wrong_block",
            subject=clean_subject,
            reason_code="wrong_block",
            note=note.strip() or "Em nghĩ trang này phục vụ học tập ạ",
            status="pending",
            response=None,
            created_at=f"Hôm nay {current_hhmm()}",
        )
        self._next_req_id += 1
        self._snapshot.requests.insert(0, req)
        return copy.deepcopy(req)

    @property
    def demo_uninstall_secret(self) -> str:
        return self._uninstall_secret

    def request_uninstall(self, parent_password: str) -> tuple[bool, str]:
        # In real Service mode, this forwards to Server/Local hash verification + writes audit event
        if len(parent_password) < 10:
            return False, "Mật khẩu phụ huynh phải có ít nhất 10 ký tự."
        if parent_password == self._uninstall_secret:
            return (
                True,
                "Xác thực hợp lệ! Đã ghi nhận sự kiện gỡ cài đặt vào nhật ký kiểm toán (F4).",
            )
        return False, "Mật khẩu chưa đúng. Vui lòng nhờ phụ huynh kiểm tra lại."

    def acknowledge_eye_rest(self) -> None:
        self._snapshot.eye_rest_due = False
        self._snapshot.eye_rest_remaining_sec = 20 * 60

    def dismiss_block_notice(self) -> None:
        self._snapshot.latest_block = None

    def trigger_demo_event(self, action: str) -> None:
        """Simulate real agent/server events immediately for UI testing & video demo."""
        snap = self._snapshot
        self._last_tick = time.monotonic()

        if action == "warn_10":
            snap.is_locked = False
            snap.remaining_sec = 10 * 60
            snap.grace_remaining_sec = 60
            snap.quota_used_min = max(0, snap.effective_quota_min - 10)
        elif action == "warn_5":
            snap.is_locked = False
            snap.remaining_sec = 5 * 60
            snap.grace_remaining_sec = 60
            snap.quota_used_min = max(0, snap.effective_quota_min - 5)
        elif action == "warn_1":
            snap.is_locked = False
            snap.remaining_sec = 60
            snap.grace_remaining_sec = 60
            snap.quota_used_min = max(0, snap.effective_quota_min - 1)
        elif action == "grace_60":
            snap.is_locked = False
            snap.remaining_sec = 0
            snap.grace_remaining_sec = 60
            snap.quota_used_min = snap.effective_quota_min
        elif action == "lock_quota":
            snap.is_locked = True
            snap.remaining_sec = 0
            snap.grace_remaining_sec = 0
            snap.lock_reason = "Đã dùng hết hạn mức thời gian trong ngày (90 phút)."
            snap.lock_owner = snap.parent_name
        elif action == "lock_schedule":
            snap.is_locked = True
            snap.lock_reason = "Hiện đang ngoài khung giờ cho phép (sau 20:30 theo lịch tuần 7×48)."
            snap.lock_owner = snap.parent_name
        elif action == "block_app":
            snap.latest_block = BlockNotice(
                kind="app",
                subject="game.exe (trùng mã băm SHA-256 của notepad_game)",
                reason="Ứng dụng nằm trong danh sách tạm chặn vào giờ học bài",
                rule_owner=snap.parent_name,
                policy_id=snap.policy_version,
                timestamp=current_hhmm(),
            )
        elif action == "block_domain":
            snap.latest_block = BlockNotice(
                kind="domain",
                subject="social-demo.example",
                reason="Thuộc nhóm 'Mạng xã hội' đang bị giới hạn cho độ tuổi 6–11",
                rule_owner="Chính sách mặc định 6–11 tuổi (Mẹ Lan áp dụng)",
                policy_id=snap.policy_version,
                timestamp=current_hhmm(),
            )
        elif action == "approve_15m":
            snap.is_locked = False
            snap.lock_reason = ""
            snap.bonus_min += 15
            snap.remaining_sec += 15 * 60
            snap.grace_remaining_sec = 60
            # Approve the newest pending more_time request if present
            for req in snap.requests:
                if req.status == "pending" and req.kind == "more_time":
                    req.status = "approved"
                    req.response = "Phụ huynh vừa duyệt cộng thêm 15 phút cho em!"
                    req.responded_at = f"Hôm nay {current_hhmm()}"
                    break
            else:
                snap.requests.insert(
                    0,
                    ChildRequestItem(
                        id=self._next_req_id,
                        kind="more_time",
                        subject="+15 phút",
                        reason_code="almost_done",
                        note="Lệnh khẩn từ Dashboard phụ huynh",
                        status="approved",
                        response="Mẹ Lan đã cộng thêm 15 phút cho Bin.",
                        created_at=f"Hôm nay {current_hhmm()}",
                        responded_at=f"Hôm nay {current_hhmm()}",
                    ),
                )
                self._next_req_id += 1
        elif action == "eye_rest":
            snap.eye_rest_due = True
            snap.eye_rest_remaining_sec = 0
        elif action == "toggle_offline":
            snap.offline_mode = not snap.offline_mode
        elif action == "reset_day":
            snap.is_locked = False
            snap.lock_reason = ""
            snap.bonus_min = 0
            snap.remaining_sec = 42 * 60
            snap.grace_remaining_sec = 60
            snap.quota_used_min = 48
            snap.eye_rest_due = False
            snap.eye_rest_remaining_sec = 20 * 60
            snap.latest_block = None

        snap.warning_stage = compute_warning_stage(
            snap.remaining_sec,
            snap.grace_remaining_sec,
            snap.is_locked,
        )


class NamedPipeServiceClient:
    """Windows Named Pipe IPC client stub for connecting Tray UI to OGK Windows Service."""

    def __init__(self, pipe_name: str = PIPE_NAME, timeout_ms: int = 1500) -> None:
        self.pipe_name = pipe_name
        self.timeout_ms = timeout_ms

    def _call(self, command: str, payload: dict | None = None) -> dict:
        if sys.platform != "win32":
            raise RuntimeError("NamedPipeServiceClient chỉ chạy trên Windows")
        import win32file  # type: ignore[import-untyped]

        req_line = json.dumps({"cmd": command, "payload": payload or {}}, ensure_ascii=False)
        handle = win32file.CreateFile(
            self.pipe_name,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
        try:
            win32file.WriteFile(handle, (req_line + "\n").encode("utf-8"))
            _, raw = win32file.ReadFile(handle, 65536)
            return json.loads(raw.decode("utf-8").strip())
        finally:
            win32file.CloseHandle(handle)

    def is_available(self) -> bool:
        try:
            res = self._call("ping")
            return bool(res.get("ok"))
        except Exception:
            return False
