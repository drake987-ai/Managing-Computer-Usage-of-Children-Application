"""Pure data models and state helpers for OpenGuard Kids Tray UI (NT1-NT6, F1-F4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class WarningStage(StrEnum):
    """Escalating time-limit warning states (F1)."""

    NONE = "none"
    MIN_10 = "min_10"
    MIN_5 = "min_5"
    MIN_1 = "min_1"
    GRACE_60S = "grace_60s"
    LOCKED = "locked"


class MascotMood(StrEnum):
    """Visual mood states rendered by MascotWidget."""

    HAPPY = "happy"
    STUDY = "study"
    REMINDER = "reminder"
    EXPLAIN = "explain"
    SLEEPY = "sleepy"
    CELEBRATE = "celebrate"
    STRETCH = "stretch"
    CHEER = "cheer"
    WAITING = "waiting"
    SHIELD = "shield"


@dataclass(slots=True)
class AppGroupBudget:
    """Budget tracker for an application category (F1 NEN CO)."""

    group_id: str
    label: str
    used_min: int
    budget_min: int | None  # None means unlimited (e.g. Study)
    accent_color: str

    def bar(self) -> tuple[int, int]:
        """(value, maximum) of the progress bar; nothing used = an empty bar."""
        maximum = 100 if self.budget_min is None else max(1, self.budget_min)
        return min(maximum, max(0, self.used_min)), maximum


@dataclass(slots=True)
class DailyStat:
    """Aggregated daily screen-time metadata (NT2-compliant, <= 90 days)."""

    date_str: str  # YYYY-MM-DD
    weekday_label: str  # T2..CN
    study_min: int
    entertainment_min: int
    other_min: int
    quota_min: int

    @property
    def total_min(self) -> int:
        return self.study_min + self.entertainment_min + self.other_min

    @property
    def non_study_min(self) -> int:
        return self.entertainment_min + self.other_min

    @property
    def within_limit(self) -> bool:
        """D-017: the daily quota (F1-1) counts *all* usage, study apps included."""
        return self.total_min <= self.quota_min


@dataclass(slots=True)
class UsageRankItem:
    """Top app or second-level domain item (NT2: no full URLs or window titles)."""

    name: str
    minutes: int
    category: str


@dataclass(slots=True)
class BlockNotice:
    """Explainable block event shown to the child (NT4)."""

    kind: str  # "app" | "domain"
    subject: str
    reason: str
    rule_owner: str
    policy_id: int
    timestamp: str
    event_seq: int = 0


# D-007: predefined reasons only, no free-text box (NT2). Must match server REASON_CODES.
REASON_CODES: tuple[str, ...] = ("homework", "almost_done", "wrong_block", "other")

REASON_LABELS: dict[str, str] = {
    "homework": "Em đang làm bài tập",
    "almost_done": "Em sắp làm xong rồi",
    "wrong_block": "Em nghĩ trang này bị chặn nhầm",
    "other": "Lý do khác",
}


def reason_label(code: str | None) -> str:
    """Kid-friendly Vietnamese label for a reason_code (D-007)."""
    return REASON_LABELS.get(code or "", "Lý do khác")


@dataclass(slots=True)
class ChildRequestItem:
    """Child voice request & parent response record (NT3, D-007: no free text)."""

    id: int
    kind: str  # "more_time" | "wrong_block"
    subject: str | None
    reason_code: str  # one of REASON_CODES
    status: str  # "pending" | "approved" | "denied"
    response: str | None
    created_at: str
    responded_at: str | None = None


@dataclass(slots=True)
class AuditEntry:
    """Parent rule-change log visible to the child (NT5, F4)."""

    ts: str
    actor_name: str
    action: str
    summary: str
    old_value: str
    new_value: str


@dataclass(slots=True)
class EmergencyResource:
    """Always-allowed educational/emergency resources (NT6)."""

    title: str
    value: str
    kind: str  # "hotline" | "url"
    description: str


@dataclass(slots=True)
class AgentSnapshot:
    """Complete read-only snapshot delivered from Service to Tray UI."""

    child_name: str
    age_band: str
    parent_name: str
    device_label: str
    policy_version: int
    quota_total_min: int
    quota_used_min: int
    bonus_min: int
    remaining_sec: int
    grace_remaining_sec: int
    is_locked: bool
    lock_reason: str
    lock_owner: str
    warning_stage: WarningStage
    today_schedule_slots: list[int]  # 48 half-hour slots (1=allowed, 0=locked)
    current_slot_index: int
    app_groups: list[AppGroupBudget] = field(default_factory=list)
    daily_history: list[DailyStat] = field(default_factory=list)  # up to 30 days
    top_apps: list[UsageRankItem] = field(default_factory=list)
    top_domains: list[UsageRankItem] = field(default_factory=list)
    requests: list[ChildRequestItem] = field(default_factory=list)
    audit_logs: list[AuditEntry] = field(default_factory=list)
    emergency_resources: list[EmergencyResource] = field(default_factory=list)
    eye_rest_remaining_sec: int = 1200
    eye_rest_due: bool = False
    study_session_min: int = 0
    study_break_due: bool = False
    latest_block: BlockNotice | None = None
    # Subjects (app name / second-level domain) blocked recently: the only values the child
    # can report as "wrong block" — no free-text input (D-007, NT2).
    recent_blocked_subjects: list[str] = field(default_factory=list)
    last_sync_at: str = ""
    offline_mode: bool = False

    @property
    def effective_quota_min(self) -> int:
        return self.quota_total_min + self.bonus_min


def normalize_subject(subject: str) -> str:
    """F3-1/NT2: a request subject is an app name or domain, never a full URL."""
    clean = subject.strip().lower()
    if not clean or "/" in clean or "\\" in clean or ":" in clean or " " in clean:
        raise ValueError("subject phải là tên ứng dụng hoặc tên miền, không phải URL")
    return clean


def compute_warning_stage(
    remaining_sec: int,
    grace_remaining_sec: int,
    is_locked: bool,
) -> WarningStage:
    """Map remaining seconds & lock flags into F1 warning stages."""
    if is_locked:
        return WarningStage.LOCKED
    if remaining_sec <= 0:
        if grace_remaining_sec > 0:
            return WarningStage.GRACE_60S
        return WarningStage.LOCKED
    if remaining_sec <= 60:
        return WarningStage.MIN_1
    if remaining_sec <= 300:
        return WarningStage.MIN_5
    if remaining_sec <= 600:
        return WarningStage.MIN_10
    return WarningStage.NONE


def compute_streak(history: list[DailyStat]) -> int:
    """Count consecutive recent days where total usage stayed within quota (D-017)."""
    streak = 0
    for day in reversed(history):
        if day.within_limit:
            streak += 1
        else:
            break
    return streak


def streak_badge(streak: int) -> tuple[str, str] | None:
    """Return (badge_title, milestone_label) for gentle habit milestones, or None."""
    if streak >= 30:
        return ("Nhà thám hiểm bền bỉ", "30 ngày giữ nhịp")
    if streak >= 14:
        return ("Nhịp sinh hoạt vàng", "14 ngày giữ nhịp")
    if streak >= 7:
        return ("Tuần lễ cân bằng", "7 ngày giữ nhịp")
    if streak >= 3:
        return ("Khởi đầu đẹp", "3 ngày giữ nhịp")
    return None


def companion_tip(snap: AgentSnapshot) -> tuple[MascotMood, str]:
    """Rule-based local companion message (short, natural Vietnamese; no external AI)."""
    if snap.is_locked:
        return (
            MascotMood.SLEEPY,
            f"Giờ nghỉ rồi: {snap.lock_reason} ({snap.lock_owner}).",
        )
    if snap.warning_stage == WarningStage.GRACE_60S:
        return (
            MascotMood.REMINDER,
            f"Còn {snap.grace_remaining_sec}s để lưu bài đang làm dở nhé.",
        )
    if snap.warning_stage in (WarningStage.MIN_1, WarningStage.MIN_5, WarningStage.MIN_10):
        return (
            MascotMood.REMINDER,
            f"Còn {format_duration_mmss(snap.remaining_sec)} nữa — sắp xong việc chưa em?",
        )
    if snap.study_break_due:
        return (
            MascotMood.STRETCH,
            f"Học {snap.study_session_min} phút rồi, đứng dậy vươn vai uống nước nhé.",
        )
    if snap.eye_rest_due:
        return (
            MascotMood.REMINDER,
            "Nhìn xa ra cửa sổ 20 giây cho mắt đỡ mỏi nha.",
        )
    streak = compute_streak(snap.daily_history)
    if streak >= 7:
        return (
            MascotMood.CELEBRATE,
            f"{streak} ngày liên tiếp giữ nhịp rất đều — tiếp tục nhé!",
        )
    if streak >= 3:
        return (
            MascotMood.CHEER,
            f"Đã được {streak} ngày giữ đúng giờ rồi đó, hay lắm!",
        )
    if snap.study_session_min >= 15:
        return (
            MascotMood.STUDY,
            f"Hôm nay em đã học {snap.study_session_min} phút — nhớ chớp mắt đều nhé.",
        )
    return (
        MascotMood.HAPPY,
        "Hôm nay cứ thoải mái học và nghỉ mắt đều nhé.",
    )


def summarize_period(history: list[DailyStat], days: int) -> dict[str, int]:
    """Summarize study/entertainment/other totals and on-target days for N recent days."""
    window = history[-days:] if days > 0 else history
    if not window:
        return {
            "days": 0,
            "total_min": 0,
            "study_min": 0,
            "entertainment_min": 0,
            "other_min": 0,
            "avg_min": 0,
            "on_target_days": 0,
        }
    study = sum(d.study_min for d in window)
    ent = sum(d.entertainment_min for d in window)
    other = sum(d.other_min for d in window)
    total = study + ent + other
    on_target = sum(1 for d in window if d.within_limit)
    return {
        "days": len(window),
        "total_min": total,
        "study_min": study,
        "entertainment_min": ent,
        "other_min": other,
        "avg_min": round(total / len(window)),
        "on_target_days": on_target,
    }


def format_duration_mmss(seconds: int) -> str:
    """Format seconds as MM:SS or Hh MMm for kid-friendly display."""
    sec = max(0, int(seconds))
    hours, rem = divmod(sec, 3600)
    minutes, s = divmod(rem, 60)
    if hours > 0:
        return f"{hours}g {minutes:02d}p"
    return f"{minutes:02d}:{s:02d}"


def format_minutes_vi(minutes: int) -> str:
    """Format integer minutes into natural Vietnamese text."""
    mins = max(0, int(minutes))
    hours, rem = divmod(mins, 60)
    if hours > 0 and rem > 0:
        return f"{hours} giờ {rem} phút"
    if hours > 0:
        return f"{hours} giờ"
    return f"{rem} phút"


def current_hhmm() -> str:
    """Return local HH:MM timestamp string for UI display."""
    return datetime.now().strftime("%H:%M")


def answer_text(
    status: str, minutes: int | None, response: str | None, set_by: str | None, kind: str = ""
) -> tuple[str, str]:
    """NT3: what the tray says when a parent answers (title, short sentence)."""
    who = set_by or "Bố mẹ"
    if status == "approved":
        if minutes:
            title, text = f"{who} cho em thêm {minutes} phút!", "Em dùng tiếp nhé."
        elif kind == "wrong_block":
            title, text = f"{who} đã xem báo chặn nhầm của em", "Bố mẹ đồng ý với em."
        else:
            title, text = f"{who} đã đồng ý", "Em dùng tiếp nhé."
    else:
        title, text = f"{who} chưa đồng ý lần này", "Em có thể hỏi lại bố mẹ sau nhé."
    if response:
        text = f"{who} nhắn: “{response}”"
    return title, text
