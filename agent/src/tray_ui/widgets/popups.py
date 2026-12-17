"""Borderless popups: NT4 block explanation, F1 60s grace, F3 20-20-20 eye rest, F4 uninstall."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import BlockNotice, MascotMood
from tray_ui.theme import PALETTE
from tray_ui.widgets.mascot import MascotWidget


class BlockExplainDialog(QDialog):
    """NT4: Explains why an app/website was blocked and who created the rule."""

    report_wrong_block = Signal(str)

    def __init__(self, notice: BlockNotice, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._notice = notice
        self.setWindowTitle("OpenGuard Kids — Giải thích chặn truy cập")
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)
        self.setMinimumWidth(420)
        self.setMaximumWidth(540)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(14)

        card = QFrame()
        card.setProperty("class", "FlatCard")
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(20, 20, 20, 20)
        card_lay.setSpacing(12)

        top = QHBoxLayout()
        top.setSpacing(14)
        mascot = MascotWidget(MascotMood.EXPLAIN, size=92)
        top.addWidget(mascot)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        kind_label = "Ứng dụng tạm dừng" if notice.kind == "app" else "Trang web tạm chặn"
        badge = QLabel(kind_label)
        badge.setStyleSheet(
            f"background-color: {PALETTE['bg_soft_blue']}; color: {PALETTE['accent_blue']}; "
            "border-radius: 10px; padding: 4px 10px; font-weight: 700; font-size: 11px;"
        )
        badge.setMaximumWidth(160)
        title_col.addWidget(badge)

        subj = QLabel(notice.subject)
        subj.setTextFormat(Qt.TextFormat.PlainText)
        subj.setWordWrap(True)
        subj.setStyleSheet("font-size: 16px; font-weight: 800;")
        title_col.addWidget(subj)
        title_col.addStretch()
        top.addLayout(title_col, 1)
        card_lay.addLayout(top)

        reason_box = QFrame()
        reason_box.setProperty("class", "SoftCreamCard")
        r_lay = QVBoxLayout(reason_box)
        r_lay.setContentsMargins(14, 12, 14, 12)
        r_lay.setSpacing(6)
        r_lay.addWidget(QLabel(f"<b>Lý do:</b> {escape(notice.reason)}"))
        r_lay.addWidget(
            QLabel(
                f"<b>Người đặt luật:</b> {escape(notice.rule_owner)} "
                f"<span style='color:{PALETTE['text_muted']}'>"
                f"(Chính sách #{notice.policy_id} · {escape(notice.timestamp)})</span>"
            )
        )
        for lbl in reason_box.findChildren(QLabel):
            lbl.setWordWrap(True)
        card_lay.addWidget(reason_box)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        wrong_btn = QPushButton("Em nghĩ bị chặn nhầm")
        wrong_btn.setProperty("class", "SecondaryBtn")
        wrong_btn.clicked.connect(self._on_wrong_block)

        ok_btn = QPushButton("Đã hiểu")
        ok_btn.setProperty("class", "PrimaryBtn")
        ok_btn.clicked.connect(self.accept)

        btn_row.addWidget(wrong_btn)
        btn_row.addStretch()
        btn_row.addWidget(ok_btn)
        card_lay.addLayout(btn_row)

        root.addWidget(card)

    def _on_wrong_block(self) -> None:
        self.report_wrong_block.emit(self._notice.subject)
        self.accept()


class GracePeriodDialog(QDialog):
    """F1: 60-second grace period notice so the child can save homework."""

    request_more_time = Signal()

    def __init__(self, grace_sec: int = 60, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sec = max(1, grace_sec)
        self.setWindowTitle("Sắp hết giờ — Hãy lưu bài nhé!")
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)
        self.setMinimumWidth(390)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)

        card = QFrame()
        card.setProperty("class", "SoftAmberCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        head = QHBoxLayout()
        head.addWidget(MascotWidget(MascotMood.REMINDER, size=82))
        text_col = QVBoxLayout()
        title = QLabel("Còn 60 giây để lưu bài!")
        title.setStyleSheet("font-size: 16px; font-weight: 800;")
        self._countdown = QLabel(f"Máy sẽ khóa sau {self._sec} giây nữa.")
        self._countdown.setWordWrap(True)
        desc = QLabel("Mèo Miu cho em thêm 1 phút ân hạn để lưu tài liệu đang làm dở.")
        desc.setWordWrap(True)
        desc.setStyleSheet(f"color: {PALETTE['text_secondary']};")
        text_col.addWidget(title)
        text_col.addWidget(self._countdown)
        text_col.addWidget(desc)
        head.addLayout(text_col, 1)
        lay.addLayout(head)

        btns = QHBoxLayout()
        ask_btn = QPushButton("Xin thêm giờ")
        ask_btn.setProperty("class", "PrimaryBtn")
        ask_btn.clicked.connect(self._ask_more)
        close_btn = QPushButton("Đang lưu bài")
        close_btn.setProperty("class", "SecondaryBtn")
        close_btn.clicked.connect(self.accept)
        btns.addWidget(ask_btn)
        btns.addStretch()
        btns.addWidget(close_btn)
        lay.addLayout(btns)

        root.addWidget(card)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)

    def _tick(self) -> None:
        self._sec = max(0, self._sec - 1)
        self._countdown.setText(f"Máy sẽ khóa sau {self._sec} giây nữa.")
        if self._sec == 0:
            self._timer.stop()
            self.accept()

    def _ask_more(self) -> None:
        self.request_more_time.emit()
        self.accept()


class EyeRestDialog(QDialog):
    """F3 (Co thi tot): 20-20-20 rule reminder for elementary students."""

    completed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sec = 20
        self.setWindowTitle("Giờ nghỉ mắt 20-20-20")
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)
        self.setMinimumWidth(400)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)

        card = QFrame()
        card.setProperty("class", "SoftGreenCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        row = QHBoxLayout()
        row.addWidget(MascotWidget(MascotMood.REMINDER, size=86))
        col = QVBoxLayout()
        title = QLabel("Cùng nghỉ mắt 20 giây nào!")
        title.setStyleSheet("font-size: 16px; font-weight: 800;")
        desc = QLabel(
            "Em đã nhìn màn hình 20 phút rồi. Hãy nhìn ra cửa sổ hoặc một vật cách xa "
            "khoảng 6 mét trong 20 giây nhé!"
        )
        desc.setWordWrap(True)
        self._timer_lbl = QLabel("Đếm ngược nghỉ mắt: 20 giây")
        self._timer_lbl.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 700;")
        col.addWidget(title)
        col.addWidget(desc)
        col.addWidget(self._timer_lbl)
        row.addLayout(col, 1)
        lay.addLayout(row)

        btn_row = QHBoxLayout()
        done_btn = QPushButton("Em đã nghỉ mắt xong")
        done_btn.setProperty("class", "GreenBtn")
        done_btn.clicked.connect(self._finish)
        btn_row.addStretch()
        btn_row.addWidget(done_btn)
        lay.addLayout(btn_row)

        root.addWidget(card)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)

    def _tick(self) -> None:
        self._sec = max(0, self._sec - 1)
        if self._sec == 0:
            self._timer_lbl.setText("Tuyệt vời! Mắt em đã được thư giãn rồi.")
            self._timer.stop()
        else:
            self._timer_lbl.setText(f"Đếm ngược nghỉ mắt: {self._sec} giây")

    def _finish(self) -> None:
        self.completed.emit()
        self.accept()


class UninstallDialog(QDialog):
    """F4 (Nen co): Legitimate uninstall requires parent password and logs audit event."""

    def __init__(self, verify_fn, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._verify_fn = verify_fn
        self.setWindowTitle("Gỡ cài đặt hợp pháp — OpenGuard Kids")
        self.setMinimumWidth(410)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)

        card = QFrame()
        card.setProperty("class", "FlatCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        title = QLabel("Xác nhận phụ huynh để gỡ cài đặt")
        title.setStyleSheet("font-size: 16px; font-weight: 800;")
        desc = QLabel(
            "Thao tác gỡ OpenGuard Kids cần mật khẩu phụ huynh và sẽ được ghi lại "
            "trong nhật ký minh bạch của hệ thống."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet(f"color: {PALETTE['text_secondary']};")

        self._pw_input = QLineEdit()
        self._pw_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_input.setPlaceholderText("Nhập mật khẩu phụ huynh (ít nhất 10 ký tự)...")

        self._status = QLabel("")
        self._status.setWordWrap(True)

        btns = QHBoxLayout()
        cancel_btn = QPushButton("Hủy")
        cancel_btn.setProperty("class", "SecondaryBtn")
        cancel_btn.clicked.connect(self.reject)

        confirm_btn = QPushButton("Xác nhận gỡ")
        confirm_btn.setProperty("class", "DangerSoftBtn")
        confirm_btn.clicked.connect(self._on_submit)

        btns.addWidget(cancel_btn)
        btns.addStretch()
        btns.addWidget(confirm_btn)

        lay.addWidget(title)
        lay.addWidget(desc)
        lay.addWidget(self._pw_input)
        lay.addWidget(self._status)
        lay.addLayout(btns)
        root.addWidget(card)

    def _on_submit(self) -> None:
        ok, msg = self._verify_fn(self._pw_input.text())
        color = PALETTE["accent_green"] if ok else PALETTE["accent_rose"]
        self._status.setStyleSheet(f"color: {color}; font-weight: 600;")
        self._status.setText(msg)
