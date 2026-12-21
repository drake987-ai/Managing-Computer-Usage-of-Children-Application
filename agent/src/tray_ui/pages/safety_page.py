"""Tab 5 (Safety & Settings): NT6 always-allowed emergency/school list + F4 uninstall."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import AgentSnapshot, EmergencyResource, MascotMood
from tray_ui.theme import PALETTE
from tray_ui.widgets.mascot import MascotWidget


class SafetyPage(QWidget):
    """NT6 emergency allowlist & F4 legitimate parent-authenticated uninstall."""

    uninstall_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._compact = False
        self._last_snap: AgentSnapshot | None = None
        self._last_resources: list[EmergencyResource] | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)

        # NT6 Card
        nt6_card = QFrame()
        nt6_card.setProperty("class", "FlatCard")
        n_lay = QVBoxLayout(nt6_card)
        n_lay.setContentsMargins(20, 18, 20, 18)
        n_lay.setSpacing(10)

        head_row = QHBoxLayout()
        head_row.setSpacing(14)
        head_row.addWidget(MascotWidget(MascotMood.SHIELD, size=76))
        h_col = QVBoxLayout()
        title = QLabel("An toàn & Trường học luôn mở (NT6)")
        title.setStyleSheet("font-size: 17px; font-weight: 800;")
        sub = QLabel("Tổng đài 111, 113/114/115 và cổng trường học không bao giờ bị chặn.")
        sub.setWordWrap(True)
        sub.setProperty("role", "secondary")
        h_col.addWidget(title)
        h_col.addWidget(sub)
        head_row.addLayout(h_col, 1)
        n_lay.addLayout(head_row)

        self._res_grid = QGridLayout()
        self._res_grid.setSpacing(12)
        n_lay.addLayout(self._res_grid)
        root.addWidget(nt6_card)

        # Device & Uninstall card (F4)
        dev_card = QFrame()
        dev_card.setProperty("class", "FlatCard")
        d_lay = QVBoxLayout(dev_card)
        d_lay.setContentsMargins(20, 18, 20, 18)
        d_lay.setSpacing(10)

        d_title = QLabel("Thông tin thiết bị & Quản trị hợp pháp")
        d_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        self._dev_info = QLabel("")
        self._dev_info.setWordWrap(True)
        self._dev_info.setStyleSheet(f"color: {PALETTE['text_secondary']};")

        btn_row = QHBoxLayout()
        uninstall_btn = QPushButton("Gỡ cài đặt hợp pháp (Cần mật khẩu phụ huynh)")
        uninstall_btn.setProperty("class", "DangerSoftBtn")
        uninstall_btn.clicked.connect(self.uninstall_requested.emit)
        btn_row.addWidget(uninstall_btn)
        btn_row.addStretch()

        d_lay.addWidget(d_title)
        d_lay.addWidget(self._dev_info)
        d_lay.addLayout(btn_row)
        root.addWidget(dev_card)
        root.addStretch()

    def set_compact_mode(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        if self._last_snap is not None:
            self._last_resources = None  # force re-layout for the new column count
            self.update_snapshot(self._last_snap)

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        self._last_snap = snap
        self._dev_info.setText(
            f"Thiết bị: <b>{escape(snap.device_label)}</b> · Bé: <b>{escape(snap.child_name)}</b> "
            f"(nhóm {escape(snap.age_band)} tuổi) · "
            f"Phụ huynh: <b>{escape(snap.parent_name)}</b> · "
            f"Chính sách v{snap.policy_version}."
        )

        if snap.emergency_resources == self._last_resources:
            return
        self._last_resources = list(snap.emergency_resources)
        while self._res_grid.count():
            item = self._res_grid.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        cols = 1 if self._compact else 2
        for idx, res in enumerate(snap.emergency_resources):
            tile = QFrame()
            tile.setProperty("class", "SoftGreenCard" if res.kind == "hotline" else "SoftBlueCard")
            t_lay = QVBoxLayout(tile)
            t_lay.setContentsMargins(16, 14, 16, 14)
            t_lay.setSpacing(6)

            name = QLabel(res.title)
            name.setTextFormat(Qt.TextFormat.PlainText)
            name.setWordWrap(True)
            name.setStyleSheet("font-size: 14px; font-weight: 800;")
            val = QLabel(res.value)
            val_color = PALETTE["accent_green"] if res.kind == "hotline" else PALETTE["accent_blue"]
            val.setStyleSheet(f"font-size: 15px; font-weight: 800; color: {val_color};")
            desc = QLabel(res.description)
            desc.setTextFormat(Qt.TextFormat.PlainText)
            desc.setWordWrap(True)
            desc.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")

            t_lay.addWidget(name)
            t_lay.addWidget(val)
            t_lay.addWidget(desc)
            if res.kind == "url":
                open_btn = QPushButton("Mở trang này")
                open_btn.setProperty("class", "SecondaryBtn")
                url = res.value
                open_btn.clicked.connect(lambda _=False, u=url: QDesktopServices.openUrl(QUrl(u)))
                t_lay.addWidget(open_btn)

            self._res_grid.addWidget(tile, idx // cols, idx % cols)
