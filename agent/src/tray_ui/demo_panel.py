"""Standalone --demo control panel for triggering F1-F4 & responsive window states."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.theme import PALETTE


class DemoControlPanel(QWidget):
    """Floating simulator shown ONLY when launched with --demo."""

    trigger_action = Signal(str)
    resize_preset = Signal(int, int)
    quit_app = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Bảng giả lập kiểm thử (--demo)")
        self.setObjectName("RootCanvas")
        self.setMinimumWidth(340)
        self.resize(360, 520)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        card = QFrame()
        card.setProperty("class", "FlatCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        title = QLabel("Giả lập tình huống đồ án")
        title.setStyleSheet("font-size: 16px; font-weight: 800;")
        sub = QLabel("Chỉ xuất hiện khi chạy kèm cờ --demo để test & quay video.")
        sub.setWordWrap(True)
        sub.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 11px;")
        lay.addWidget(title)
        lay.addWidget(sub)

        grid = QGridLayout()
        grid.setSpacing(8)
        buttons = [
            ("Cảnh báo 10 phút", "warn_10"),
            ("Cảnh báo 5 phút", "warn_5"),
            ("Cảnh báo 1 phút", "warn_1"),
            ("60s ân hạn lưu bài", "grace_60"),
            ("Khóa: Hết quota", "lock_quota"),
            ("Khóa: Ngoài lịch 7×48", "lock_schedule"),
            ("Chặn App (SHA-256)", "block_app"),
            ("Chặn Web (DNS)", "block_domain"),
            ("Phụ huynh duyệt +15p", "approve_15m"),
            ("Nhắc nghỉ mắt 20-20-20", "eye_rest"),
            ("Bật/Tắt Ngoại tuyến", "toggle_offline"),
            ("Reset về mặc định", "reset_day"),
        ]
        for idx, (lbl, action) in enumerate(buttons):
            btn = QPushButton(lbl)
            btn.setProperty("class", "SecondaryBtn")
            btn.clicked.connect(lambda _=False, a=action: self.trigger_action.emit(a))
            grid.addWidget(btn, idx // 2, idx % 2)
        lay.addLayout(grid)

        size_lbl = QLabel("Test nhanh tỉ lệ màn hình:")
        size_lbl.setStyleSheet("font-weight: 700; font-size: 12px; padding-top: 6px;")
        lay.addWidget(size_lbl)

        s_grid = QGridLayout()
        s_grid.setSpacing(8)
        presets = [
            ("16:9 (1280×720)", 1280, 720),
            ("4:3 (1024×768)", 1024, 768),
            ("Nửa màn (740×680)", 740, 680),
            ("Rộng (1440×860)", 1440, 860),
        ]
        for idx, (lbl, w, h) in enumerate(presets):
            btn = QPushButton(lbl)
            btn.setProperty("class", "ChipBtn")
            btn.clicked.connect(lambda _=False, pw=w, ph=h: self.resize_preset.emit(pw, ph))
            s_grid.addWidget(btn, idx // 2, idx % 2)
        lay.addLayout(s_grid)

        quit_btn = QPushButton("Thoát Demo")
        quit_btn.setProperty("class", "DangerSoftBtn")
        quit_btn.clicked.connect(self.quit_app.emit)
        lay.addWidget(quit_btn)

        root.addWidget(card)
