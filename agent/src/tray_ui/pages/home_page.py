"""Tab 1 (Home): Live countdown, mascot companion, app group budgets, and today's schedule."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import (
    AgentSnapshot,
    AppGroupBudget,
    MascotMood,
    WarningStage,
    format_duration_mmss,
    format_minutes_vi,
)
from tray_ui.theme import PALETTE
from tray_ui.widgets.charts import CircularQuotaRing, ScheduleStripWidget
from tray_ui.widgets.mascot import MascotWidget


class HomePage(QWidget):
    """Kid-friendly today overview page."""

    go_more_time = Signal()
    go_wrong_block = Signal()
    open_eye_rest = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._compact = False
        self._last_groups: list[AppGroupBudget] | None = None

        self._root = QVBoxLayout(self)
        self._root.setContentsMargins(0, 0, 0, 0)
        self._root.setSpacing(16)

        # Hero Card: Mascot + Speech Bubble + Ring
        self._hero = QFrame()
        self._hero.setProperty("class", "FlatCard")
        self._hero_grid = QGridLayout(self._hero)
        self._hero_grid.setContentsMargins(24, 22, 24, 22)
        self._hero_grid.setSpacing(18)

        left_box = QHBoxLayout()
        left_box.setSpacing(18)
        self._mascot = MascotWidget(MascotMood.HAPPY, size=124)
        left_box.addWidget(self._mascot)

        speech_col = QVBoxLayout()
        speech_col.setSpacing(8)
        self._greeting = QLabel("Chào Bin!")
        self._greeting.setStyleSheet("font-size: 22px; font-weight: 800;")

        self._bubble = QFrame()
        self._bubble.setProperty("class", "SoftCreamCard")
        b_lay = QVBoxLayout(self._bubble)
        b_lay.setContentsMargins(14, 10, 14, 10)
        self._speech_lbl = QLabel("Hôm nay em vẫn còn nhiều thời gian để học và thư giãn nhé!")
        self._speech_lbl.setWordWrap(True)
        self._speech_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._speech_lbl.setStyleSheet("font-size: 13px; font-weight: 600;")
        b_lay.addWidget(self._speech_lbl)

        self._meta_lbl = QLabel("")
        self._meta_lbl.setWordWrap(True)
        self._meta_lbl.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        more_btn = QPushButton("Xin thêm giờ")
        more_btn.setProperty("class", "PrimaryBtn")
        more_btn.clicked.connect(self.go_more_time.emit)

        wrong_btn = QPushButton("Trang bị chặn nhầm")
        wrong_btn.setProperty("class", "SecondaryBtn")
        wrong_btn.clicked.connect(self.go_wrong_block.emit)

        eye_btn = QPushButton("Nghỉ mắt 20-20-20")
        eye_btn.setProperty("class", "SecondaryBtn")
        eye_btn.clicked.connect(self.open_eye_rest.emit)

        btn_row.addWidget(more_btn)
        btn_row.addWidget(wrong_btn)
        btn_row.addWidget(eye_btn)
        btn_row.addStretch()

        speech_col.addWidget(self._greeting)
        speech_col.addWidget(self._bubble)
        speech_col.addWidget(self._meta_lbl)
        speech_col.addLayout(btn_row)
        left_box.addLayout(speech_col, 1)

        self._ring = CircularQuotaRing()
        self._ring.setFixedSize(164, 164)

        self._left_wrap = QWidget()
        self._left_wrap.setLayout(left_box)
        self._hero_grid.addWidget(self._left_wrap, 0, 0)
        self._hero_grid.addWidget(self._ring, 0, 1, Qt.AlignmentFlag.AlignCenter)
        self._hero_grid.setColumnStretch(0, 1)
        self._root.addWidget(self._hero)

        # Middle responsive row: App group budgets + Eye rest & Sync cards
        self._mid_grid = QGridLayout()
        self._mid_grid.setSpacing(16)

        self._groups_card = QFrame()
        self._groups_card.setProperty("class", "FlatCard")
        self._groups_lay = QVBoxLayout(self._groups_card)
        self._groups_lay.setContentsMargins(20, 18, 20, 18)
        self._groups_lay.setSpacing(12)
        g_title = QLabel("Ngân sách theo nhóm ứng dụng")
        g_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        self._groups_sub = QLabel(
            "Nhóm miễn trừ (Học tập) chạy bộ đếm độc lập — vẫn nhắc nghỉ mắt & giải lao định kỳ."
        )
        self._groups_sub.setWordWrap(True)
        self._groups_sub.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")
        self._groups_lay.addWidget(g_title)
        self._groups_lay.addWidget(self._groups_sub)
        self._groups_body = QVBoxLayout()
        self._groups_body.setSpacing(10)
        self._groups_lay.addLayout(self._groups_body)

        self._status_card = QFrame()
        self._status_card.setProperty("class", "FlatCard")
        s_lay = QVBoxLayout(self._status_card)
        s_lay.setContentsMargins(20, 18, 20, 18)
        s_lay.setSpacing(12)
        s_title = QLabel("Sức khỏe & Trạng thái đồng bộ")
        s_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        s_lay.addWidget(s_title)

        self._eye_pill = QFrame()
        self._eye_pill.setProperty("class", "SoftGreenCard")
        ep_lay = QVBoxLayout(self._eye_pill)
        ep_lay.setContentsMargins(14, 12, 14, 12)
        self._eye_lbl = QLabel("")
        self._eye_lbl.setWordWrap(True)
        self._eye_lbl.setStyleSheet("font-weight: 600;")
        ep_lay.addWidget(self._eye_lbl)
        s_lay.addWidget(self._eye_pill)

        self._sync_pill = QFrame()
        self._sync_pill.setProperty("class", "SoftBlueCard")
        sp_lay = QVBoxLayout(self._sync_pill)
        sp_lay.setContentsMargins(14, 12, 14, 12)
        self._sync_lbl = QLabel("")
        self._sync_lbl.setWordWrap(True)
        sp_lay.addWidget(self._sync_lbl)
        s_lay.addWidget(self._sync_pill)
        s_lay.addStretch()

        self._mid_grid.addWidget(self._groups_card, 0, 0)
        self._mid_grid.addWidget(self._status_card, 0, 1)
        self._mid_grid.setColumnStretch(0, 3)
        self._mid_grid.setColumnStretch(1, 2)
        self._root.addLayout(self._mid_grid)

        # Bottom Card: Today's 48-slot schedule
        sched_card = QFrame()
        sched_card.setProperty("class", "FlatCard")
        sc_lay = QVBoxLayout(sched_card)
        sc_lay.setContentsMargins(20, 18, 20, 18)
        sc_lay.setSpacing(8)
        sc_title = QLabel("Khung giờ được phép hôm nay (lịch 7×48)")
        sc_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        sc_sub = QLabel(
            "Màu xanh: giờ được phép · Màu cam: khung 30 phút hiện tại · Màu xám: giờ nghỉ ngơi"
        )
        sc_sub.setWordWrap(True)
        sc_sub.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")
        self._schedule_strip = ScheduleStripWidget()
        sc_lay.addWidget(sc_title)
        sc_lay.addWidget(sc_sub)
        sc_lay.addWidget(self._schedule_strip)
        self._root.addWidget(sched_card)
        self._root.addStretch()

    def set_compact_mode(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        self._hero_grid.removeWidget(self._ring)
        self._mid_grid.removeWidget(self._groups_card)
        self._mid_grid.removeWidget(self._status_card)

        if compact:
            self._hero_grid.addWidget(self._ring, 1, 0, Qt.AlignmentFlag.AlignCenter)
            self._mid_grid.addWidget(self._groups_card, 0, 0)
            self._mid_grid.addWidget(self._status_card, 1, 0)
            self._mid_grid.setColumnStretch(1, 0)
        else:
            self._hero_grid.addWidget(self._ring, 0, 1, Qt.AlignmentFlag.AlignCenter)
            self._mid_grid.addWidget(self._groups_card, 0, 0)
            self._mid_grid.addWidget(self._status_card, 0, 1)
            self._mid_grid.setColumnStretch(0, 3)
            self._mid_grid.setColumnStretch(1, 2)

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        self._greeting.setText(f"Chào {snap.child_name}!")
        if snap.is_locked:
            self._mascot.set_mood(MascotMood.SLEEPY)
            self._speech_lbl.setText(
                f"Máy đang tạm nghỉ: {snap.lock_reason} (Quy định từ {snap.lock_owner})."
            )
        elif snap.warning_stage in (WarningStage.MIN_1, WarningStage.MIN_5, WarningStage.MIN_10):
            self._mascot.set_mood(MascotMood.REMINDER)
            self._speech_lbl.setText(
                f"Chú ý nhé! Em chỉ còn {format_duration_mmss(snap.remaining_sec)} "
                "nữa là hết giờ hôm nay."
            )
        elif snap.warning_stage == WarningStage.GRACE_60S:
            self._mascot.set_mood(MascotMood.REMINDER)
            self._speech_lbl.setText(
                f"Đang ở 60 giây ân hạn ({snap.grace_remaining_sec}s) — "
                "hãy lưu bài đang làm dở ngay nhé!"
            )
        else:
            self._mascot.set_mood(MascotMood.HAPPY)
            self._speech_lbl.setText(
                "Hôm nay Mèo Miu đang đồng hành cùng em. Giữ nhịp học và nghỉ mắt điều độ nhé!"
            )

        bonus_note = f" (đã cộng +{snap.bonus_min} phút)" if snap.bonus_min > 0 else ""
        self._meta_lbl.setText(
            f"Đã dùng {format_minutes_vi(snap.quota_used_min)} / "
            f"{format_minutes_vi(snap.effective_quota_min)}{bonus_note} · "
            f"Thiết bị: {snap.device_label}"
        )

        self._ring.set_data(
            snap.remaining_sec,
            snap.effective_quota_min,
            snap.warning_stage,
            snap.is_locked,
        )
        self._schedule_strip.set_schedule(snap.today_schedule_slots, snap.current_slot_index)

        self._update_eye_and_sync(snap)

        # Rebuild app group budget bars only when they change (M4)
        if snap.app_groups == self._last_groups:
            return
        self._last_groups = list(snap.app_groups)
        while self._groups_body.count():
            item = self._groups_body.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for grp in snap.app_groups:
            row_w = QWidget()
            r_lay = QVBoxLayout(row_w)
            r_lay.setContentsMargins(0, 0, 0, 0)
            r_lay.setSpacing(4)

            top_r = QHBoxLayout()
            name_lbl = QLabel(grp.label)
            name_lbl.setStyleSheet("font-weight: 700;")
            if grp.exempt_from_daily:
                val_text = (
                    f"{grp.used_min} phút · Độc lập (không trừ giờ ngày)"
                    if grp.budget_min is None
                    else f"{grp.used_min} / {grp.budget_min} phút · Độc lập"
                )
            elif grp.budget_min is None:
                val_text = f"{grp.used_min} phút · Không giới hạn riêng"
            else:
                val_text = f"{grp.used_min} / {grp.budget_min} phút"
            val_lbl = QLabel(val_text)
            val_lbl.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")
            top_r.addWidget(name_lbl)
            top_r.addStretch()
            top_r.addWidget(val_lbl)
            r_lay.addLayout(top_r)

            bar = QProgressBar()
            bar.setTextVisible(False)
            bar.setFixedHeight(10)
            if grp.budget_min is None:
                bar.setMaximum(100)
                bar.setValue(min(100, max(20, grp.used_min)))
            else:
                bar.setMaximum(max(1, grp.budget_min))
                bar.setValue(min(grp.budget_min, grp.used_min))
            bar.setStyleSheet(
                f"QProgressBar {{ background-color: {PALETTE['pill_neutral']}; "
                "border-radius: 5px; border: none; }}"
                f"QProgressBar::chunk {{ background-color: {grp.accent_color}; "
                "border-radius: 5px; }}"
            )
            r_lay.addWidget(bar)
            self._groups_body.addWidget(row_w)

    def _update_eye_and_sync(self, snap: AgentSnapshot) -> None:
        if snap.study_break_due:
            self._eye_lbl.setText(
                f"Em đã học tập {snap.study_session_min} phút rồi! "
                "Hãy đứng dậy vươn vai, uống nước và nghỉ mắt 5 phút nhé."
            )
        elif snap.eye_rest_due:
            self._eye_lbl.setText("Đến giờ nghỉ mắt 20-20-20 rồi! Hãy nhìn xa 6m trong 20 giây.")
        else:
            study_note = (
                f" · Học tập hôm nay: {snap.study_session_min} phút"
                if snap.study_session_min > 0
                else ""
            )
            self._eye_lbl.setText(
                "Nghỉ mắt 20-20-20 tiếp theo sau: "
                f"{format_duration_mmss(snap.eye_rest_remaining_sec)}{study_note}"
            )

        if snap.offline_mode:
            self._sync_lbl.setText(
                "Đang mất kết nối mạng: áp dụng chính sách cục bộ và đệm sự kiện an toàn."
            )
        else:
            self._sync_lbl.setText(
                f"Đã kết nối {snap.parent_name} · Chính sách v{snap.policy_version} · "
                f"Đồng bộ lúc {snap.last_sync_at}"
            )
