"""Borderless popups: NT4 block explanation, F1 60s grace, F3 20-20-20 eye rest, F4 uninstall."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import BlockNotice, MascotMood
from tray_ui.theme import PALETTE
from tray_ui.widgets.mascot import MascotWidget


class BlockExplainDialog(QDialog):
    """NT4: Explains why an app/website was blocked and who created the rule."""

    report_wrong_block = Signal(str)
    request_more_time = Signal()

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

        more_btn = QPushButton("Xin thêm giờ")
        more_btn.setProperty("class", "SecondaryBtn")
        more_btn.clicked.connect(self._on_more_time)

        ok_btn = QPushButton("Đã hiểu")
        ok_btn.setProperty("class", "PrimaryBtn")
        ok_btn.clicked.connect(self.accept)

        btn_row.addWidget(wrong_btn)
        btn_row.addWidget(more_btn)
        btn_row.addStretch()
        btn_row.addWidget(ok_btn)
        card_lay.addLayout(btn_row)

        root.addWidget(card)

    def _on_wrong_block(self) -> None:
        self.report_wrong_block.emit(self._notice.subject)
        self.accept()

    def _on_more_time(self) -> None:
        self.request_more_time.emit()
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
        title = QLabel("Còn 60 giây để lưu bài")
        title.setStyleSheet("font-size: 16px; font-weight: 800;")
        self._countdown = QLabel(f"Tự khóa sau {self._sec}s.")
        self._countdown.setWordWrap(True)
        desc = QLabel("Lưu nhanh bài đang làm dở nhé.")
        desc.setWordWrap(True)
        desc.setProperty("role", "secondary")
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
    """F3 (Co thi tot): Gentle, concise 20-20-20 eye rest reminder with 5-min snooze."""

    completed = Signal()
    snoozed = Signal(int)  # minutes

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sec = 20
        self.setWindowTitle("Nghỉ mắt 20 giây")
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)
        self.setMinimumWidth(360)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)

        card = QFrame()
        card.setProperty("class", "SoftGreenCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)

        row = QHBoxLayout()
        row.addWidget(MascotWidget(MascotMood.STRETCH, size=80))
        col = QVBoxLayout()
        title = QLabel("Nghỉ mắt 20 giây nhé!")
        title.setStyleSheet("font-size: 15px; font-weight: 800;")
        desc = QLabel("Nhìn xa ra cửa sổ và vươn vai một chút cho đỡ mỏi nha.")
        desc.setWordWrap(True)
        self._timer_lbl = QLabel("Còn 20 giây")
        self._timer_lbl.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 700;")
        col.addWidget(title)
        col.addWidget(desc)
        col.addWidget(self._timer_lbl)
        row.addLayout(col, 1)
        lay.addLayout(row)

        btn_row = QHBoxLayout()
        snooze_btn = QPushButton("Nhắc lại sau 5p")
        snooze_btn.setProperty("class", "SecondaryBtn")
        snooze_btn.clicked.connect(self._snooze)
        done_btn = QPushButton("Xong rồi")
        done_btn.setProperty("class", "GreenBtn")
        done_btn.clicked.connect(self._finish)
        btn_row.addWidget(snooze_btn)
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
            self._timer_lbl.setText("Xong rồi, tiếp tục thôi!")
            self._timer.stop()
        else:
            self._timer_lbl.setText(f"Còn {self._sec} giây")

    def _snooze(self) -> None:
        self._timer.stop()
        self.snoozed.emit(5)
        self.accept()

    def _finish(self) -> None:
        self._timer.stop()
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


TERMS_AND_PRIVACY_TEXT = (
    "ĐIỀU KHOẢN SỬ DỤNG & CHÍNH SÁCH MINH BẠCH (NT1–NT6)\n\n"
    "1. Mục đích đồng hành (không theo dõi lén):\n"
    "OpenGuard Kids giúp em cân bằng giữa học tập, nghỉ mắt và giải trí cùng ba mẹ. "
    "Biểu tượng ứng dụng luôn hiển thị rõ trên khay hệ thống; nếu biểu tượng tắt, "
    "dịch vụ sẽ tạm dừng kiểm soát.\n\n"
    "2. Dữ liệu bắt buộc để đồng hồ hoạt động:\n"
    "- Tổng thời gian sử dụng màn hình theo ngày và theo phân mục (Học tập / Trò chơi / Khác).\n"
    "- Số lần chặn trang/ứng dụng và các yêu cầu 'Xin thêm giờ' em gửi cho ba mẹ.\n\n"
    "3. Dữ liệu chi tiết TÙY CHỌN (em có quyền bật/tắt bất cứ lúc nào):\n"
    "- Bảng xếp hạng tên ứng dụng (.exe) dùng nhiều nhất.\n"
    "- Bảng xếp hạng tên miền chính (ví dụ: vio.edu.vn) đã truy cập.\n"
    "Nếu em tắt một mục, bảng xếp hạng đó sẽ để trống trên cả màn hình của em và ba mẹ.\n\n"
    "4. Cam kết KHÔNG BAO GIỜ ghi nhận (NT2):\n"
    "- Không đọc tin nhắn, email, bài làm riêng hay lịch sử gõ phím (mật khẩu).\n"
    "- Không chụp ảnh màn hình, không bật camera hay micro.\n"
    "- Không lưu đường dẫn chi tiết bên trong trang web (chỉ tên miền chính).\n\n"
    "5. Quyền an toàn khẩn cấp & lưu trữ (NT5, NT6):\n"
    "- Tổng đài 111, 113/114/115 và cổng trường học không bao giờ bị chặn.\n"
    "- Mọi dữ liệu chỉ lưu tối đa 90 ngày và ba mẹ có thể xóa toàn bộ bất cứ lúc nào.\n"
    "- Mọi thay đổi luật của ba mẹ đều hiển thị rõ trong Nhật ký minh bạch."
)


class ConsentDialog(QDialog):
    """Mandatory Terms & Privacy dialog: child must scroll to the bottom before accepting."""

    def __init__(
        self,
        *,
        share_top_apps: bool = True,
        share_top_domains: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Điều khoản & Chính sách Minh bạch — OpenGuard Kids")
        self.setMinimumSize(520, 520)
        self._scrolled_to_end = False

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(12)

        card = QFrame()
        card.setProperty("class", "FlatCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        head = QHBoxLayout()
        head.addWidget(MascotWidget(MascotMood.STUDY, size=76))
        t_col = QVBoxLayout()
        title = QLabel("Đọc kỹ trước khi bắt đầu cùng 4chi!")
        title.setStyleSheet("font-size: 16px; font-weight: 800;")
        sub = QLabel("Hãy cuộn đọc hết điều khoản bên dưới để biết rõ ứng dụng ghi nhận gì về em.")
        sub.setWordWrap(True)
        sub.setStyleSheet(f"color: {PALETTE['text_secondary']};")
        t_col.addWidget(title)
        t_col.addWidget(sub)
        head.addLayout(t_col, 1)
        lay.addLayout(head)

        self._terms_box = QTextEdit()
        self._terms_box.setReadOnly(True)
        self._terms_box.setPlainText(TERMS_AND_PRIVACY_TEXT)
        self._terms_box.setMinimumHeight(210)
        lay.addWidget(self._terms_box)

        self._scroll_hint = QLabel("⬇ Hãy cuộn xuống cuối văn bản để mở nút Đồng ý.")
        self._scroll_hint.setStyleSheet(f"color: {PALETTE['accent_orange']}; font-weight: 700;")
        lay.addWidget(self._scroll_hint)

        self._cb_apps = QCheckBox("Đồng ý hiển thị bảng xếp hạng ứng dụng (.exe) dùng nhiều")
        self._cb_apps.setChecked(share_top_apps)
        self._cb_domains = QCheckBox("Đồng ý hiển thị bảng xếp hạng tên miền chính đã truy cập")
        self._cb_domains.setChecked(share_top_domains)
        lay.addWidget(self._cb_apps)
        lay.addWidget(self._cb_domains)

        self._cb_agree = QCheckBox("Em đã đọc hết toàn bộ điều khoản và chính sách ở trên")
        self._cb_agree.setEnabled(False)
        self._cb_agree.toggled.connect(self._update_accept_state)
        lay.addWidget(self._cb_agree)

        btns = QHBoxLayout()
        cancel_btn = QPushButton("Chưa đồng ý (Thoát)")
        cancel_btn.setProperty("class", "SecondaryBtn")
        cancel_btn.clicked.connect(self.reject)

        self._accept_btn = QPushButton("Đồng ý && Bắt đầu")  # "&&" shows one "&"
        self._accept_btn.setProperty("class", "GreenBtn")
        self._accept_btn.setEnabled(False)
        self._accept_btn.clicked.connect(self.accept)

        btns.addWidget(cancel_btn)
        btns.addStretch()
        btns.addWidget(self._accept_btn)
        lay.addLayout(btns)
        root.addWidget(card)

        sb = self._terms_box.verticalScrollBar()
        sb.valueChanged.connect(self._on_scroll)
        sb.rangeChanged.connect(self._check_fit_later)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self._check_fit_later()

    def _check_fit_later(self, *_range: int) -> None:
        """The scroll range is only known after layout: before that it is 0 for any text."""
        QTimer.singleShot(0, self, self._unlock_if_text_fits)

    def _unlock_if_text_fits(self) -> None:
        if self.isVisible() and self._terms_box.verticalScrollBar().maximum() <= 0:
            self._unlock_after_scroll()

    def _on_scroll(self, value: int) -> None:
        sb = self._terms_box.verticalScrollBar()
        if value >= max(0, sb.maximum() - 4):
            self._unlock_after_scroll()

    def _unlock_after_scroll(self) -> None:
        if self._scrolled_to_end:
            return
        self._scrolled_to_end = True
        self._scroll_hint.setText(
            "✓ Em đã đọc đến cuối điều khoản. Tích chọn bên dưới để tiếp tục."
        )
        self._scroll_hint.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 700;")
        self._cb_agree.setEnabled(True)

    def _update_accept_state(self) -> None:
        self._accept_btn.setEnabled(self._scrolled_to_end and self._cb_agree.isChecked())

    @property
    def share_top_apps(self) -> bool:
        return bool(self._cb_apps.isChecked())

    @property
    def share_top_domains(self) -> bool:
        return bool(self._cb_domains.isChecked())
