"""Responsive desktop MainWindow (adaptive sidebar + 5 pages) for OpenGuard Kids."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent, QIcon, QResizeEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import AgentSnapshot, format_duration_mmss
from tray_ui.pages.home_page import HomePage
from tray_ui.pages.privacy_page import PrivacyPage
from tray_ui.pages.requests_page import RequestsPage
from tray_ui.pages.safety_page import SafetyPage
from tray_ui.pages.settings_page import SettingsPage
from tray_ui.pages.stats_page import StatsPage
from tray_ui.settings import TraySettings
from tray_ui.theme import PALETTE, TRAY_ICO_PATH, TRAY_ICON_PATH

NAV_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("home", "●", "Hôm nay"),
    ("stats", "◔", "Thống kê"),
    ("requests", "✎", "Yêu cầu"),
    ("privacy", "♥", "Minh bạch"),
    ("safety", "✚", "An toàn"),
    ("settings", "⚙", "Cài đặt"),
)


class MainWindow(QMainWindow):
    """Responsive desktop window adapting from widescreen (16:9) to narrow half-screen."""

    more_time_submitted = Signal(str)  # reason_code
    wrong_block_submitted = Signal(str, str)  # subject, reason_code
    eye_rest_requested = Signal()
    uninstall_requested = Signal()
    settings_changed = Signal(object)  # TraySettings
    privacy_prefs_changed = Signal(bool, bool)  # share_top_apps, share_top_domains
    open_terms_requested = Signal()
    week_view_requested = Signal()  # D-009

    def __init__(
        self,
        demo_mode: bool = False,
        settings: TraySettings | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._demo_mode = demo_mode
        self._allow_close = False
        self._sidebar_compact = False
        self._nav_buttons: dict[str, QPushButton] = {}
        self._tab_index: dict[str, int] = {}

        self.setWindowTitle("OpenGuard Kids — Bạn đồng hành của em")
        icon_path = TRAY_ICO_PATH if TRAY_ICO_PATH.exists() else TRAY_ICON_PATH
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))
        self.setMinimumSize(680, 500)
        self.resize(1080, 700)

        root_widget = QWidget()
        root_widget.setObjectName("RootCanvas")
        self.setCentralWidget(root_widget)

        outer = QHBoxLayout(root_widget)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Left borderless sidebar
        self._sidebar = QWidget()
        self._sidebar.setObjectName("Sidebar")
        self._sidebar.setFixedWidth(214)
        s_lay = QVBoxLayout(self._sidebar)
        s_lay.setContentsMargins(14, 20, 14, 18)
        s_lay.setSpacing(6)

        self._brand_lbl = QLabel("OpenGuard Kids")
        self._brand_lbl.setStyleSheet(
            f"font-size: 16px; font-weight: 800; "
            f"color: {PALETTE['accent_orange']}; padding: 4px 8px;"
        )
        self._sub_brand = QLabel("Công cụ đồng hành")
        self._sub_brand.setProperty("role", "muted")
        self._sub_brand.setStyleSheet("padding: 0 8px 10px 8px;")
        s_lay.addWidget(self._brand_lbl)
        s_lay.addWidget(self._sub_brand)

        # Stack of scroll-wrapped pages
        self._stack = QStackedWidget()
        self.home_page = HomePage()
        self.stats_page = StatsPage()
        self.requests_page = RequestsPage()
        self.privacy_page = PrivacyPage()
        self.safety_page = SafetyPage()
        self.settings_page = SettingsPage(settings)

        pages = {
            "home": self.home_page,
            "stats": self.stats_page,
            "requests": self.requests_page,
            "privacy": self.privacy_page,
            "safety": self.safety_page,
            "settings": self.settings_page,
        }

        for idx, (key, glyph, label) in enumerate(NAV_ITEMS):
            btn = QPushButton(f"  {glyph}   {label}")
            btn.setProperty("class", "NavButton")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, k=key: self.select_tab(k))
            self._nav_buttons[key] = btn
            self._tab_index[key] = idx
            s_lay.addWidget(btn)

            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            wrap = QWidget()
            wrap.setObjectName("RootCanvas")
            w_lay = QVBoxLayout(wrap)
            w_lay.setContentsMargins(24, 22, 24, 24)
            w_lay.addWidget(pages[key])
            scroll.setWidget(wrap)
            self._stack.addWidget(scroll)

        s_lay.addStretch()

        self._sidebar_timer = QLabel("Còn lại: --:--")
        self._sidebar_timer.setObjectName("SidebarTimer")
        self._sidebar_timer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        s_lay.addWidget(self._sidebar_timer)

        outer.addWidget(self._sidebar)
        outer.addWidget(self._stack, 1)

        # Wire page signals
        self.home_page.go_more_time.connect(lambda: self.select_tab("requests"))
        self.home_page.go_wrong_block.connect(lambda: self.select_tab("requests"))
        self.home_page.open_eye_rest.connect(self.eye_rest_requested.emit)
        self.requests_page.more_time_submitted.connect(self.more_time_submitted.emit)
        self.requests_page.wrong_block_submitted.connect(self.wrong_block_submitted.emit)
        self.safety_page.uninstall_requested.connect(self.uninstall_requested.emit)
        self.settings_page.settings_changed.connect(self.settings_changed.emit)
        self.privacy_page.privacy_prefs_changed.connect(self.privacy_prefs_changed.emit)
        self.privacy_page.open_terms_requested.connect(self.open_terms_requested.emit)
        self.stats_page.week_view_requested.connect(self.week_view_requested.emit)
        if settings is not None:
            self.privacy_page.set_privacy_prefs(settings.share_top_apps, settings.share_top_domains)
            self.stats_page.set_privacy_prefs(settings.share_top_apps, settings.share_top_domains)

        self.select_tab("home")

    def select_tab(self, tab_key: str) -> None:
        idx = self._tab_index.get(tab_key, 0)
        self._stack.setCurrentIndex(idx)
        for key, btn in self._nav_buttons.items():
            btn.setProperty("active", "true" if key == tab_key else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def open_wrong_block_with_subject(self, subject: str) -> None:
        self.requests_page.prefill_wrong_block(subject)
        self.select_tab("requests")
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        time_txt = "Đã khóa" if snap.is_locked else format_duration_mmss(snap.remaining_sec)
        if self._sidebar_compact:
            self._sidebar_timer.setText(time_txt)
        else:
            self._sidebar_timer.setText(f"Còn lại: {time_txt}")

        self.home_page.update_snapshot(snap)
        self.stats_page.update_snapshot(snap)
        self.requests_page.update_snapshot(snap)
        self.privacy_page.update_snapshot(snap)
        self.safety_page.update_snapshot(snap)

    def allow_force_close(self) -> None:
        self._allow_close = True

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        compact = self.width() < 860
        if compact != self._sidebar_compact:
            self._sidebar_compact = compact
            self._apply_responsive_layout(compact)

    def _apply_responsive_layout(self, compact: bool) -> None:
        if compact:
            self._sidebar.setFixedWidth(74)
            self._brand_lbl.setText("OGK")
            self._sub_brand.hide()
            for key, glyph, _label in NAV_ITEMS:
                btn = self._nav_buttons[key]
                btn.setText(glyph)
                btn.setProperty("compact", "true")
                btn.style().unpolish(btn)
                btn.style().polish(btn)
        else:
            self._sidebar.setFixedWidth(214)
            self._brand_lbl.setText("OpenGuard Kids")
            self._sub_brand.show()
            for key, glyph, label in NAV_ITEMS:
                btn = self._nav_buttons[key]
                btn.setText(f"  {glyph}   {label}")
                btn.setProperty("compact", "false")
                btn.style().unpolish(btn)
                btn.style().polish(btn)

        self.home_page.set_compact_mode(compact)
        self.stats_page.set_compact_mode(compact)
        self.requests_page.set_compact_mode(compact)
        self.privacy_page.set_compact_mode(compact)
        self.safety_page.set_compact_mode(compact)
        self.settings_page.set_compact_mode(compact)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if self._allow_close:
            event.accept()
            return
        # NT1: Keep running visibly in system tray when user closes main window
        event.ignore()
        self.hide()
