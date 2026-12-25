"""Windows System Tray controller with NT1 startup notice & F5 fail-safe visibility check."""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from tray_ui.models import AgentSnapshot, WarningStage, format_duration_mmss
from tray_ui.theme import TRAY_ICO_PATH, TRAY_ICON_PATH


class TrayController(QObject):
    """Manages the always-visible system tray icon and context menu (NT1, F5)."""

    open_tab_requested = Signal(str)
    quit_requested = Signal()
    week_view_requested = Signal()  # D-009 "Xem cả tuần"

    def __init__(self, demo_mode: bool = False, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._demo_mode = demo_mode
        self._tray: QSystemTrayIcon | None = None
        self._last_notified_stage: WarningStage = WarningStage.NONE
        self._last_eye_rest_due: bool = False
        self._last_study_break_due: bool = False
        self._menu: QMenu | None = None
        self._status_action: QAction | None = None

    def start(self) -> bool:
        """Create and show tray icon. Returns False if tray cannot be displayed (F5)."""
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return False

        icon_path = TRAY_ICO_PATH if TRAY_ICO_PATH.exists() else TRAY_ICON_PATH
        icon = QIcon(str(icon_path))
        if icon.isNull():
            return False

        tray = QSystemTrayIcon(icon, self)
        tray.setToolTip("OpenGuard Kids — Đang đồng hành cùng em")

        menu = QMenu()
        self._status_action = menu.addAction("Thời gian còn lại: --:--")
        self._status_action.setEnabled(False)
        menu.addSeparator()

        actions = [
            ("Mở OpenGuard Kids", "home"),
            ("Thống kê Tuần & Tháng", "stats"),
            ("Xin thêm giờ / Báo chặn nhầm", "requests"),
            ("Ứng dụng này ghi nhận gì về em", "privacy"),
            ("An toàn & Trường học (111)", "safety"),
        ]
        for label, tab_key in actions:
            act = menu.addAction(label)
            act.triggered.connect(lambda _=False, k=tab_key: self.open_tab_requested.emit(k))
        week_act = menu.addAction("Xem cả tuần trên trang web")  # D-009
        week_act.triggered.connect(self.week_view_requested.emit)

        # No "quit" for the child outside --demo: closing the tray would stop enforcement
        # (F5-9), so it is not offered as a one-click menu item.
        if self._demo_mode:
            menu.addSeparator()
            exit_act = menu.addAction("Đóng giao diện (Demo)")
            exit_act.triggered.connect(self.quit_requested.emit)

        self._menu = menu
        tray.setContextMenu(menu)
        tray.activated.connect(self._on_activated)
        tray.show()

        if not tray.isVisible():
            return False

        self._tray = tray
        tray.showMessage(
            "OpenGuard Kids đã sẵn sàng!",
            "4chi đang đồng hành cùng em. Bấm vào biểu tượng để xem thời gian còn lại.",
            QSystemTrayIcon.MessageIcon.Information,
            4000,
        )
        return True

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.open_tab_requested.emit("home")

    def notify(self, title: str, text: str) -> None:
        """A plain toast (e.g. the parent's answer to a request, NT3)."""
        if self._tray is not None:
            self._tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Information, 6000)

    def update_from_snapshot(self, snap: AgentSnapshot) -> None:
        if self._tray is None:
            return
        time_text = "Đã khóa" if snap.is_locked else format_duration_mmss(snap.remaining_sec)
        self._tray.setToolTip(f"OpenGuard Kids — {snap.child_name}: còn {time_text}")
        if self._status_action is not None:
            self._status_action.setText(f"{snap.child_name} · Còn lại: {time_text}")

        # Trigger F1 notifications at 10, 5, 1 minute marks once per stage transition
        stage = snap.warning_stage
        if stage != self._last_notified_stage:
            self._last_notified_stage = stage
            if stage == WarningStage.MIN_10:
                self._tray.showMessage(
                    "Còn 10 phút sử dụng hôm nay",
                    "4chi nhắc nhẹ: em sắp hết thời gian giải trí hôm nay nhé.",
                    QSystemTrayIcon.MessageIcon.Information,
                    4000,
                )
            elif stage == WarningStage.MIN_5:
                self._tray.showMessage(
                    "Còn 5 phút nữa thôi!",
                    "Em chuẩn bị lưu bài hoặc gửi yêu cầu xin thêm giờ nếu cần nha.",
                    QSystemTrayIcon.MessageIcon.Warning,
                    4500,
                )
            elif stage == WarningStage.MIN_1:
                self._tray.showMessage(
                    "Còn 1 phút cuối!",
                    "Sau đó em sẽ có thêm 60 giây ân hạn để lưu bài đang làm dở.",
                    QSystemTrayIcon.MessageIcon.Warning,
                    5000,
                )

        # Health & study rest reminders (apply even during exempt study time!)
        if snap.study_break_due and not self._last_study_break_due:
            self._tray.showMessage(
                "Nhắc nghỉ giải lao khi học tập",
                (
                    f"Em đã học {snap.study_session_min} phút rồi. "
                    "Đứng dậy vươn vai và nghỉ mắt 5 phút nhé!"
                ),
                QSystemTrayIcon.MessageIcon.Information,
                5000,
            )
        elif snap.eye_rest_due and not self._last_eye_rest_due:
            self._tray.showMessage(
                "Nhắc nghỉ mắt 20-20-20",
                "Em đã dùng máy 20 phút. Hãy nhìn xa khoảng 6 mét trong 20 giây để bảo vệ mắt nhé!",
                QSystemTrayIcon.MessageIcon.Information,
                4500,
            )
        self._last_eye_rest_due = snap.eye_rest_due
        self._last_study_break_due = snap.study_break_due
