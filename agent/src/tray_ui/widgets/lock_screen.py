"""Lock explanation window (F1, NT3, NT4, NT6).

D-008: the real lock is Windows' own `LockWorkStation`, done by the service. This is an ordinary
window (closable, not full-screen, not forced on top) that tells the child *why* the computer is
locked and *who* set the rule, shown during the 60s grace period and whenever the child signs
back in during locked time. It never blocks emergency resources.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import REASON_LABELS, AgentSnapshot, EmergencyResource, MascotMood
from tray_ui.theme import PALETTE
from tray_ui.widgets.mascot import MascotWidget


class LockScreenWindow(QWidget):
    """Explains a quota/schedule lock; offers 'Xin thêm giờ' and NT6 resources."""

    ask_more_time = Signal(str)  # reason_code (D-007)
    demo_unlock_requested = Signal()

    def __init__(self, demo_mode: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._demo_mode = demo_mode
        self.setWindowTitle("Đã đến giờ nghỉ ngơi — OpenGuard Kids")
        self.setObjectName("RootCanvas")
        self.setMinimumSize(640, 480)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        holder = QWidget()
        holder.setObjectName("RootCanvas")
        scroll.setWidget(holder)

        center_lay = QVBoxLayout(holder)
        center_lay.setContentsMargins(28, 28, 28, 28)
        center_lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        container = QFrame()
        container.setProperty("class", "FlatCard")
        container.setMaximumWidth(780)
        lay = QVBoxLayout(container)
        lay.setContentsMargins(28, 28, 28, 28)
        lay.setSpacing(18)

        # Header with sleepy calico mascot
        header = QHBoxLayout()
        header.setSpacing(20)
        header.addWidget(MascotWidget(MascotMood.SLEEPY, size=128))

        info_col = QVBoxLayout()
        info_col.setSpacing(6)
        pill = QLabel("Đến giờ nghỉ ngơi rồi")
        pill.setStyleSheet(
            f"background-color: {PALETTE['bg_soft_cream']}; "
            f"color: {PALETTE['accent_orange_hover']}; "
            "border-radius: 10px; padding: 5px 12px; font-weight: 700;"
        )
        pill.setMaximumWidth(180)
        self._title = QLabel("Máy tạm nghỉ một chút nhé!")
        self._title.setStyleSheet("font-size: 22px; font-weight: 800;")
        self._reason_lbl = QLabel("")
        self._reason_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._reason_lbl.setWordWrap(True)
        self._reason_lbl.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 14px;")
        self._owner_lbl = QLabel("")
        self._owner_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._owner_lbl.setWordWrap(True)
        self._owner_lbl.setStyleSheet(f"color: {PALETTE['text_muted']}; font-size: 12px;")
        info_col.addWidget(pill)
        info_col.addWidget(self._title)
        info_col.addWidget(self._reason_lbl)
        info_col.addWidget(self._owner_lbl)
        header.addLayout(info_col, 1)
        lay.addLayout(header)

        # Inline "Xin thêm giờ" (NT3)
        ask_card = QFrame()
        ask_card.setProperty("class", "SoftCreamCard")
        ask_lay = QVBoxLayout(ask_card)
        ask_lay.setContentsMargins(16, 14, 16, 14)
        ask_lay.setSpacing(8)
        ask_title = QLabel(
            "Nếu em có việc gấp hoặc đang làm dở bài tập, "
            "hãy chọn lý do để gửi yêu cầu xin thêm giờ ngay tại đây:"
        )
        ask_title.setWordWrap(True)
        ask_title.setStyleSheet("font-weight: 700;")
        ask_row = QHBoxLayout()
        self._reason_combo = QComboBox()
        for code in ("homework", "almost_done", "other"):
            self._reason_combo.addItem(REASON_LABELS[code], code)
        ask_btn = QPushButton("Gửi xin thêm giờ")
        ask_btn.setProperty("class", "PrimaryBtn")
        ask_btn.clicked.connect(self._send_request)
        ask_row.addWidget(self._reason_combo, 1)
        ask_row.addWidget(ask_btn)
        self._ask_feedback = QLabel("")
        self._ask_feedback.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 600;")
        ask_lay.addWidget(ask_title)
        ask_lay.addLayout(ask_row)
        ask_lay.addWidget(self._ask_feedback)
        lay.addWidget(ask_card)

        # NT6 Always-available emergency & school resources
        nt6_card = QFrame()
        nt6_card.setProperty("class", "SoftGreenCard")
        nt6_lay = QVBoxLayout(nt6_card)
        nt6_lay.setContentsMargins(16, 14, 16, 14)
        nt6_lay.setSpacing(10)
        nt6_title = QLabel("Luôn mở mọi lúc — An toàn & Trường học (NT6)")
        nt6_title.setStyleSheet(f"font-weight: 800; color: {PALETTE['accent_green']};")
        nt6_sub = QLabel(
            "Việc khóa máy không bao giờ chặn cuộc gọi khẩn cấp của hệ điều hành, "
            "Tổng đài 111 và trang trường học."
        )
        nt6_sub.setWordWrap(True)
        nt6_sub.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")
        nt6_lay.addWidget(nt6_title)
        nt6_lay.addWidget(nt6_sub)

        self._nt6_grid = QGridLayout()
        self._nt6_grid.setSpacing(8)
        nt6_lay.addLayout(self._nt6_grid)
        lay.addWidget(nt6_card)

        # Footer action (safe demo return / minimize)
        footer = QHBoxLayout()
        footer.addStretch()
        if self._demo_mode:
            unlock_btn = QPushButton("Tạm mở lại (Chế độ Demo)")
            unlock_btn.setProperty("class", "SecondaryBtn")
            unlock_btn.clicked.connect(self.demo_unlock_requested.emit)
            footer.addWidget(unlock_btn)
        lay.addLayout(footer)

        center_lay.addWidget(container)
        self._last_resources: list[EmergencyResource] | None = None

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        self._title.setText(f"Chào {snap.child_name}, máy tạm nghỉ một chút nhé!")
        reason = snap.lock_reason or "Đã hết thời gian sử dụng hôm nay."
        self._reason_lbl.setText(f"Lý do: {reason}")
        self._owner_lbl.setText(f"Quy định bởi: {snap.lock_owner or snap.parent_name}")

        # Rebuild NT6 resource tiles only when they change (M4: no per-second widget churn)
        if snap.emergency_resources == self._last_resources:
            return
        self._last_resources = list(snap.emergency_resources)
        while self._nt6_grid.count():
            item = self._nt6_grid.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for idx, res in enumerate(snap.emergency_resources):
            tile = QFrame()
            tile.setProperty("class", "FlatCard")
            t_lay = QVBoxLayout(tile)
            t_lay.setContentsMargins(12, 10, 12, 10)
            t_lay.setSpacing(4)
            t_lbl = QLabel(res.title)
            t_lbl.setTextFormat(Qt.TextFormat.PlainText)
            t_lbl.setStyleSheet("font-weight: 700;")
            t_lbl.setWordWrap(True)
            v_lbl = QLabel(res.value)
            v_lbl.setStyleSheet(f"color: {PALETTE['accent_blue']}; font-weight: 700;")
            t_lay.addWidget(t_lbl)
            t_lay.addWidget(v_lbl)
            if res.kind == "url":
                open_btn = QPushButton("Mở trang")
                open_btn.setProperty("class", "SecondaryBtn")
                url = res.value
                open_btn.clicked.connect(lambda _=False, u=url: QDesktopServices.openUrl(QUrl(u)))
                t_lay.addWidget(open_btn)
            self._nt6_grid.addWidget(tile, idx // 2, idx % 2)

    def _send_request(self) -> None:
        self.ask_more_time.emit(str(self._reason_combo.currentData()))
        self._ask_feedback.setText("Đã gửi yêu cầu tới phụ huynh! Hãy chờ phản hồi nhé.")
