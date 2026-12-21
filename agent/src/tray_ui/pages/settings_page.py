"""Settings page for OpenGuard Kids Tray UI (theme, rest cycle, alert sound, 3 font sizes)."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.settings import SOUND_LABELS, TraySettings, play_alert_sound


class SettingsPage(QWidget):
    """User preferences: Light/Dark/System, eye-rest interval, sound toggle/kind, 3 font sizes."""

    settings_changed = Signal(object)  # emits TraySettings

    def __init__(
        self,
        initial: TraySettings | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._compact = False
        self._loading = True
        self._settings = (initial or TraySettings()).normalized()

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)

        header = QFrame()
        header.setProperty("class", "FlatCard")
        h_lay = QVBoxLayout(header)
        h_lay.setContentsMargins(20, 18, 20, 18)
        h_lay.setSpacing(4)
        title = QLabel("Cài đặt giao diện & Nhắc nhở")
        title.setStyleSheet("font-size: 18px; font-weight: 800;")
        sub = QLabel("Tùy chỉnh trải nghiệm hiển thị, chu kỳ nghỉ mắt và âm báo trên máy này.")
        sub.setWordWrap(True)
        sub.setProperty("role", "secondary")
        h_lay.addWidget(title)
        h_lay.addWidget(sub)
        root.addWidget(header)

        self._grid = QGridLayout()
        self._grid.setSpacing(16)

        # Card 1: Theme & 3 Font Sizes
        self._display_card = QFrame()
        self._display_card.setProperty("class", "FlatCard")
        d_lay = QVBoxLayout(self._display_card)
        d_lay.setContentsMargins(20, 18, 20, 18)
        d_lay.setSpacing(12)

        d_title = QLabel("Giao diện & Cỡ chữ")
        d_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        d_lay.addWidget(d_title)

        t_lbl = QLabel("Chủ đề màu sắc:")
        t_lbl.setStyleSheet("font-weight: 700;")
        self._theme_combo = QComboBox()
        self._theme_combo.addItem("Sáng (mặc định)", "light")
        self._theme_combo.addItem("Tối (dịu mắt ban đêm)", "dark")
        self._theme_combo.addItem("Theo hệ thống Windows", "system")
        d_lay.addWidget(t_lbl)
        d_lay.addWidget(self._theme_combo)

        f_lbl = QLabel("Cỡ chữ (3 mức — tự co giãn không vỡ khung):")
        f_lbl.setWordWrap(True)
        f_lbl.setStyleSheet("font-weight: 700;")
        self._font_combo = QComboBox()
        self._font_combo.addItem("Nhỏ (12px — gọn nhiều thông tin)", "small")
        self._font_combo.addItem("Vừa (13px — mặc định)", "medium")
        self._font_combo.addItem("Lớn (15px — dễ đọc cho trẻ nhỏ)", "large")
        d_lay.addWidget(f_lbl)
        d_lay.addWidget(self._font_combo)

        preview_card = QFrame()
        preview_card.setProperty("class", "SoftCreamCard")
        pv_lay = QVBoxLayout(preview_card)
        pv_lay.setContentsMargins(12, 10, 12, 10)
        self._preview_lbl = QLabel(
            "Xem trước: Mèo Miu đang đồng hành cùng em học tập và nghỉ mắt điều độ!"
        )
        self._preview_lbl.setWordWrap(True)
        pv_lay.addWidget(self._preview_lbl)
        d_lay.addWidget(preview_card)
        d_lay.addStretch()

        # Card 2: Rest Interval & Sound
        self._sound_card = QFrame()
        self._sound_card.setProperty("class", "FlatCard")
        s_lay = QVBoxLayout(self._sound_card)
        s_lay.setContentsMargins(20, 18, 20, 18)
        s_lay.setSpacing(12)

        s_title = QLabel("Nhắc nghỉ mắt & Âm báo")
        s_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        s_lay.addWidget(s_title)

        r_lbl = QLabel("Chu kỳ nhắc nghỉ mắt:")
        r_lbl.setStyleSheet("font-weight: 700;")
        self._rest_combo = QComboBox()
        self._rest_combo.addItem("Mỗi 20 phút (quy tắc 20-20-20)", 20)
        self._rest_combo.addItem("Mỗi 30 phút", 30)
        self._rest_combo.addItem("Mỗi 45 phút (theo tiết học)", 45)
        s_lay.addWidget(r_lbl)
        s_lay.addWidget(self._rest_combo)

        self._sound_check = QCheckBox("Bật âm báo nhẹ khi nhắc nghỉ hoặc cảnh báo giờ")
        self._sound_check.setStyleSheet("font-weight: 600;")
        s_lay.addWidget(self._sound_check)

        k_lbl = QLabel("Kiểu âm báo:")
        k_lbl.setStyleSheet("font-weight: 700;")
        sound_row = QHBoxLayout()
        sound_row.setSpacing(8)
        self._sound_combo = QComboBox()
        for key, label in SOUND_LABELS.items():
            self._sound_combo.addItem(label, key)
        test_btn = QPushButton("Nghe thử")
        test_btn.setProperty("class", "SecondaryBtn")
        test_btn.clicked.connect(self._on_test_sound)
        sound_row.addWidget(self._sound_combo, 1)
        sound_row.addWidget(test_btn)
        s_lay.addWidget(k_lbl)
        s_lay.addLayout(sound_row)
        s_lay.addStretch()

        self._grid.addWidget(self._display_card, 0, 0)
        self._grid.addWidget(self._sound_card, 0, 1)
        self._grid.setColumnStretch(0, 1)
        self._grid.setColumnStretch(1, 1)
        root.addLayout(self._grid)
        root.addStretch()

        self._apply_values(self._settings)
        self._theme_combo.currentIndexChanged.connect(self._emit_change)
        self._font_combo.currentIndexChanged.connect(self._emit_change)
        self._rest_combo.currentIndexChanged.connect(self._emit_change)
        self._sound_check.toggled.connect(self._emit_change)
        self._sound_combo.currentIndexChanged.connect(self._emit_change)
        self._loading = False

    def _apply_values(self, s: TraySettings) -> None:
        self._theme_combo.setCurrentIndex(max(0, self._theme_combo.findData(s.theme)))
        self._font_combo.setCurrentIndex(max(0, self._font_combo.findData(s.font_size)))
        self._rest_combo.setCurrentIndex(max(0, self._rest_combo.findData(s.eye_rest_min)))
        self._sound_check.setChecked(s.sound_enabled)
        self._sound_combo.setCurrentIndex(max(0, self._sound_combo.findData(s.sound_kind)))
        self._sound_combo.setEnabled(s.sound_enabled)

    def _current(self) -> TraySettings:
        return TraySettings(
            theme=str(self._theme_combo.currentData()),
            eye_rest_min=int(self._rest_combo.currentData()),
            sound_enabled=bool(self._sound_check.isChecked()),
            sound_kind=str(self._sound_combo.currentData()),
            font_size=str(self._font_combo.currentData()),
        ).normalized()

    def _emit_change(self) -> None:
        if self._loading:
            return
        cfg = self._current()
        self._sound_combo.setEnabled(cfg.sound_enabled)
        self.settings_changed.emit(cfg)

    def _on_test_sound(self) -> None:
        cfg = self._current()
        if cfg.sound_enabled:
            play_alert_sound(True, cfg.sound_kind)

    def set_compact_mode(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        self._grid.removeWidget(self._display_card)
        self._grid.removeWidget(self._sound_card)
        if compact:
            self._grid.addWidget(self._display_card, 0, 0)
            self._grid.addWidget(self._sound_card, 1, 0)
            self._grid.setColumnStretch(1, 0)
        else:
            self._grid.addWidget(self._display_card, 0, 0)
            self._grid.addWidget(self._sound_card, 0, 1)
            self._grid.setColumnStretch(0, 1)
            self._grid.setColumnStretch(1, 1)
