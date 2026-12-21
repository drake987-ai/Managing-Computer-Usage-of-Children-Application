"""Tab 4 (Transparency & Rule Audit): NT1 elementary-friendly explanation + NT5 audit log."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import AgentSnapshot, AuditEntry, MascotMood
from tray_ui.theme import PALETTE
from tray_ui.widgets.mascot import MascotWidget


class PrivacyPage(QWidget):
    """NT1 ('Ứng dụng này ghi nhận gì về em') & NT5 (Parent rule-change log)."""

    privacy_prefs_changed = Signal(bool, bool)  # share_top_apps, share_top_domains
    open_terms_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._compact = False
        self._last_audit: list[AuditEntry] | None = None
        self._syncing_prefs = False

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)

        # Header banner
        banner = QFrame()
        banner.setProperty("class", "FlatCard")
        b_lay = QHBoxLayout(banner)
        b_lay.setContentsMargins(22, 18, 22, 18)
        b_lay.setSpacing(18)
        b_lay.addWidget(MascotWidget(MascotMood.STUDY, size=108))

        text_col = QVBoxLayout()
        text_col.setSpacing(6)
        title = QLabel("Ứng dụng này ghi nhận gì về em?")
        title.setStyleSheet("font-size: 20px; font-weight: 800;")
        desc = QLabel(
            "OpenGuard Kids là bạn đồng hành cùng em và ba mẹ — không phải phần mềm theo dõi lén. "
            "Mọi dữ liệu chỉ được giữ tối đa 90 ngày và ba mẹ có thể xóa sạch bất cứ lúc nào."
        )
        desc.setWordWrap(True)
        desc.setProperty("role", "secondary")
        text_col.addWidget(title)
        text_col.addWidget(desc)
        b_lay.addLayout(text_col, 1)
        root.addWidget(banner)

        # Two side-by-side transparency cards (NT1 + NT2)
        self._cols_grid = QGridLayout()
        self._cols_grid.setSpacing(16)

        self._yes_card = QFrame()
        self._yes_card.setProperty("class", "SoftGreenCard")
        y_lay = QVBoxLayout(self._yes_card)
        y_lay.setContentsMargins(20, 18, 20, 18)
        y_lay.setSpacing(8)
        y_title = QLabel("✓ Những gì ứng dụng CÓ ghi nhận")
        y_title.setStyleSheet(
            f"font-size: 15px; font-weight: 800; color: {PALETTE['accent_green']};"
        )
        y_lay.addWidget(y_title)
        for line in (
            "• Tên ứng dụng em đã mở (ví dụ: Word, Scratch).",
            "• Tên trang web chính (ví dụ: vio.edu.vn) để lọc trang không phù hợp lứa tuổi.",
            "• Thời gian em dùng máy bao lâu trong ngày để tính giờ nghỉ mắt và hạn mức.",
            "• Lịch sử khi có trang bị chặn hoặc khi em bấm gửi 'Xin thêm giờ'.",
        ):
            lbl = QLabel(line)
            lbl.setWordWrap(True)
            y_lay.addWidget(lbl)
        y_lay.addStretch()

        self._no_card = QFrame()
        self._no_card.setProperty("class", "SoftRoseCard")
        n_lay = QVBoxLayout(self._no_card)
        n_lay.setContentsMargins(20, 18, 20, 18)
        n_lay.setSpacing(8)
        n_title = QLabel("✕ Những gì ứng dụng KHÔNG BAO GIỜ xem")
        n_title.setStyleSheet(
            f"font-size: 15px; font-weight: 800; color: {PALETTE['accent_rose']};"
        )
        n_lay.addWidget(n_title)
        for line in (
            "• KHÔNG đọc tin nhắn, email hay bài làm riêng của em.",
            "• KHÔNG ghi lại những phím em đã gõ (mật khẩu, bài viết).",
            "• KHÔNG chụp ảnh màn hình hay bật camera/micro của em.",
            "• KHÔNG lưu đường dẫn chi tiết bên trong trang web hay tiêu đề cửa sổ.",
        ):
            lbl = QLabel(line)
            lbl.setWordWrap(True)
            n_lay.addWidget(lbl)
        n_lay.addStretch()

        self._cols_grid.addWidget(self._yes_card, 0, 0)
        self._cols_grid.addWidget(self._no_card, 0, 1)
        root.addLayout(self._cols_grid)

        # Child granular privacy controls (NT2/NT5)
        prefs_card = QFrame()
        prefs_card.setProperty("class", "SoftBlueCard")
        p_lay = QVBoxLayout(prefs_card)
        p_lay.setContentsMargins(20, 16, 20, 16)
        p_lay.setSpacing(8)
        p_head = QHBoxLayout()
        p_title = QLabel("Tùy chỉnh mức chia sẻ thông tin chi tiết của em")
        p_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        terms_btn = QPushButton("Xem lại Điều khoản")
        terms_btn.setProperty("class", "SecondaryBtn")
        terms_btn.clicked.connect(self.open_terms_requested.emit)
        p_head.addWidget(p_title)
        p_head.addStretch()
        p_head.addWidget(terms_btn)
        p_lay.addLayout(p_head)
        p_sub = QLabel(
            "Biểu đồ tổng thời gian màn hình và phân mục (Học tập/Trò chơi/Khác) luôn hoạt động. "
            "Nếu em tắt 1 mục bên dưới, bảng xếp hạng chi tiết đó sẽ để trống."
        )
        p_sub.setWordWrap(True)
        p_sub.setProperty("role", "secondary")
        p_lay.addWidget(p_sub)

        self._cb_share_apps = QCheckBox(
            "Cho phép hiển thị bảng xếp hạng ứng dụng (.exe) dùng nhiều"
        )
        self._cb_share_apps.setChecked(True)
        self._cb_share_domains = QCheckBox("Cho phép hiển thị bảng xếp hạng trang web chính")
        self._cb_share_domains.setChecked(True)
        self._cb_share_apps.toggled.connect(self._on_pref_toggled)
        self._cb_share_domains.toggled.connect(self._on_pref_toggled)
        p_lay.addWidget(self._cb_share_apps)
        p_lay.addWidget(self._cb_share_domains)
        root.addWidget(prefs_card)

        # Parent rule-change audit log (NT5)
        audit_card = QFrame()
        audit_card.setProperty("class", "FlatCard")
        a_lay = QVBoxLayout(audit_card)
        a_lay.setContentsMargins(20, 18, 20, 18)
        a_lay.setSpacing(10)
        a_title = QLabel("Nhật ký thay đổi luật của phụ huynh (NT5)")
        a_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        a_sub = QLabel(
            "Mỗi lần ba mẹ thay đổi hạn mức hoặc danh sách trang web, "
            "hệ thống đều ghi rõ để em biết."
        )
        a_sub.setWordWrap(True)
        a_sub.setProperty("role", "secondary")
        a_lay.addWidget(a_title)
        a_lay.addWidget(a_sub)
        self._audit_body = QVBoxLayout()
        self._audit_body.setSpacing(8)
        a_lay.addLayout(self._audit_body)
        root.addWidget(audit_card)
        root.addStretch()

    def set_privacy_prefs(self, share_top_apps: bool, share_top_domains: bool) -> None:
        self._syncing_prefs = True
        self._cb_share_apps.setChecked(share_top_apps)
        self._cb_share_domains.setChecked(share_top_domains)
        self._syncing_prefs = False

    def _on_pref_toggled(self) -> None:
        if self._syncing_prefs:
            return
        self.privacy_prefs_changed.emit(
            bool(self._cb_share_apps.isChecked()),
            bool(self._cb_share_domains.isChecked()),
        )

    def set_compact_mode(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        self._cols_grid.removeWidget(self._yes_card)
        self._cols_grid.removeWidget(self._no_card)
        if compact:
            self._cols_grid.addWidget(self._yes_card, 0, 0)
            self._cols_grid.addWidget(self._no_card, 1, 0)
        else:
            self._cols_grid.addWidget(self._yes_card, 0, 0)
            self._cols_grid.addWidget(self._no_card, 0, 1)

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        if snap.audit_logs == self._last_audit:
            return
        self._last_audit = list(snap.audit_logs)
        while self._audit_body.count():
            item = self._audit_body.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for entry in snap.audit_logs:
            row = QFrame()
            row.setStyleSheet(
                f"background-color: {PALETTE['bg_canvas']}; border-radius: 12px; border: none;"
            )
            r_lay = QVBoxLayout(row)
            r_lay.setContentsMargins(14, 10, 14, 10)
            r_lay.setSpacing(4)

            top = QHBoxLayout()
            act = QLabel(f"<b>{escape(entry.action)}</b> · bởi {escape(entry.actor_name)}")
            ts = QLabel(entry.ts)
            ts.setTextFormat(Qt.TextFormat.PlainText)
            ts.setStyleSheet(f"color: {PALETTE['text_muted']}; font-size: 11px;")
            top.addWidget(act)
            top.addStretch()
            top.addWidget(ts)
            r_lay.addLayout(top)

            summary = QLabel(entry.summary)
            summary.setTextFormat(Qt.TextFormat.PlainText)
            summary.setWordWrap(True)
            diff = QLabel(
                f"Trước: {escape(entry.old_value)}  →  Mới: <b>{escape(entry.new_value)}</b>"
            )
            diff.setWordWrap(True)
            diff.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")
            r_lay.addWidget(summary)
            r_lay.addWidget(diff)
            self._audit_body.addWidget(row)
