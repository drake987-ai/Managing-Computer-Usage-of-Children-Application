"""Tab 3 (Requests & Feedback): NT3 'Xin them gio' and 'Trang nay bi chan nham'."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import (
    REASON_LABELS,
    AgentSnapshot,
    ChildRequestItem,
    MascotMood,
    reason_label,
)
from tray_ui.theme import PALETTE
from tray_ui.widgets.mascot import MascotWidget


class RequestsPage(QWidget):
    """NT3: Gives the child a voice with tracked parent responses.

    D-007: reasons are picked from a fixed list (no free-text box, NT2).
    D-016: the child does not pick minutes; the parent decides when approving.
    """

    more_time_submitted = Signal(str)  # reason_code
    wrong_block_submitted = Signal(str, str)  # subject, reason_code

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._compact = False

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)

        head_card = QFrame()
        head_card.setProperty("class", "FlatCard")
        hc_lay = QHBoxLayout(head_card)
        hc_lay.setContentsMargins(18, 14, 18, 14)
        hc_lay.setSpacing(14)
        hc_lay.addWidget(MascotWidget(MascotMood.WAITING, size=74))
        hc_col = QVBoxLayout()
        hc_title = QLabel("Gửi lời nhắn tới ba mẹ")
        hc_title.setStyleSheet("font-size: 16px; font-weight: 800;")
        hc_sub = QLabel("Cần thêm giờ hay gặp trang bị chặn nhầm, cứ gửi để ba mẹ xem nhé.")
        hc_sub.setWordWrap(True)
        hc_sub.setProperty("role", "secondary")
        hc_col.addWidget(hc_title)
        hc_col.addWidget(hc_sub)
        hc_lay.addLayout(hc_col, 1)
        root.addWidget(head_card)

        self._forms_grid = QGridLayout()
        self._forms_grid.setSpacing(16)

        # Card 1: Xin thêm giờ
        self._more_card = QFrame()
        self._more_card.setProperty("class", "FlatCard")
        m_lay = QVBoxLayout(self._more_card)
        m_lay.setContentsMargins(20, 18, 20, 18)
        m_lay.setSpacing(10)
        m_title = QLabel("Xin thêm giờ")
        m_title.setStyleSheet("font-size: 16px; font-weight: 800;")
        m_desc = QLabel("Chọn lý do rồi bấm gửi. Bố mẹ sẽ quyết định cho thêm bao nhiêu phút.")
        m_desc.setWordWrap(True)
        m_desc.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")

        self._reason_combo = QComboBox()
        for code in ("homework", "almost_done", "other"):
            self._reason_combo.addItem(REASON_LABELS[code], code)

        self._more_status = QLabel("")
        self._more_status.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 600;")

        more_btn = QPushButton("Gửi xin thêm giờ")
        more_btn.setProperty("class", "PrimaryBtn")
        more_btn.clicked.connect(self._submit_more)

        m_lay.addWidget(m_title)
        m_lay.addWidget(m_desc)
        m_lay.addWidget(self._reason_combo)
        m_lay.addWidget(self._more_status)
        m_lay.addWidget(more_btn)

        # Card 2: Trang này bị chặn nhầm
        self._wrong_card = QFrame()
        self._wrong_card.setProperty("class", "FlatCard")
        w_lay = QVBoxLayout(self._wrong_card)
        w_lay.setContentsMargins(20, 18, 20, 18)
        w_lay.setSpacing(10)
        w_title = QLabel("Em nghĩ trang / ứng dụng này bị chặn nhầm")
        w_title.setWordWrap(True)
        w_title.setStyleSheet("font-size: 16px; font-weight: 800;")
        w_desc = QLabel(
            "Nếu một trang học tập hay phần mềm bị chặn nhầm, "
            "hãy chọn nó trong danh sách vừa bị chặn để bố mẹ xem lại nhé."
        )
        w_desc.setWordWrap(True)
        w_desc.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")

        # Only subjects that were actually blocked can be reported (no free text, NT2).
        self._subject_combo = QComboBox()
        self._wrong_reason_combo = QComboBox()
        self._wrong_reason_combo.addItem("Em cần trang này để học", "homework")
        self._wrong_reason_combo.addItem(REASON_LABELS["other"], "other")

        self._wrong_status = QLabel("")
        self._wrong_status.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 600;")

        self._wrong_btn = QPushButton("Gửi báo chặn nhầm")
        self._wrong_btn.setProperty("class", "GreenBtn")
        self._wrong_btn.clicked.connect(self._submit_wrong)

        w_lay.addWidget(w_title)
        w_lay.addWidget(w_desc)
        w_lay.addWidget(self._subject_combo)
        w_lay.addWidget(self._wrong_reason_combo)
        w_lay.addWidget(self._wrong_status)
        w_lay.addStretch()
        w_lay.addWidget(self._wrong_btn)

        self._forms_grid.addWidget(self._more_card, 0, 0)
        self._forms_grid.addWidget(self._wrong_card, 0, 1)
        root.addLayout(self._forms_grid)

        # History card
        hist_card = QFrame()
        hist_card.setProperty("class", "FlatCard")
        h_lay = QVBoxLayout(hist_card)
        h_lay.setContentsMargins(20, 18, 20, 18)
        h_lay.setSpacing(10)
        h_title = QLabel("Lịch sử yêu cầu & Phản hồi từ phụ huynh")
        h_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        h_lay.addWidget(h_title)
        self._hist_body = QVBoxLayout()
        self._hist_body.setSpacing(10)
        h_lay.addLayout(self._hist_body)
        root.addWidget(hist_card)
        root.addStretch()

        self._last_requests: list[ChildRequestItem] | None = None
        self._last_subjects: list[str] | None = None
        self._pending_prefill: str | None = None

    def prefill_wrong_block(self, subject: str) -> None:
        idx = self._subject_combo.findData(subject)
        if idx < 0:
            self._subject_combo.insertItem(0, subject, subject)
            idx = 0
            self._pending_prefill = subject
        self._subject_combo.setCurrentIndex(idx)
        self._wrong_reason_combo.setFocus()

    def set_compact_mode(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        self._forms_grid.removeWidget(self._more_card)
        self._forms_grid.removeWidget(self._wrong_card)
        if compact:
            self._forms_grid.addWidget(self._more_card, 0, 0)
            self._forms_grid.addWidget(self._wrong_card, 1, 0)
        else:
            self._forms_grid.addWidget(self._more_card, 0, 0)
            self._forms_grid.addWidget(self._wrong_card, 0, 1)

    def _submit_more(self) -> None:
        self.more_time_submitted.emit(str(self._reason_combo.currentData()))
        self._more_status.setText("Đã gửi yêu cầu xin thêm giờ tới phụ huynh!")

    def _submit_wrong(self) -> None:
        subj = self._subject_combo.currentData()
        if not subj:
            self._wrong_status.setText("Hiện chưa có trang hay ứng dụng nào bị chặn.")
            return
        self.wrong_block_submitted.emit(str(subj), str(self._wrong_reason_combo.currentData()))
        self._wrong_status.setText("Đã gửi báo chặn nhầm để phụ huynh kiểm tra!")

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        # Rebuild only when data changed (M4: no widget churn every second).
        if snap.recent_blocked_subjects != self._last_subjects:
            self._last_subjects = list(snap.recent_blocked_subjects)
            current = self._subject_combo.currentData() or self._pending_prefill
            self._subject_combo.clear()
            subjects = list(snap.recent_blocked_subjects)
            if self._pending_prefill and self._pending_prefill not in subjects:
                subjects.insert(0, self._pending_prefill)
            for subj in subjects:
                self._subject_combo.addItem(subj, subj)
            if current:
                idx = self._subject_combo.findData(current)
                if idx >= 0:
                    self._subject_combo.setCurrentIndex(idx)
            self._wrong_btn.setEnabled(bool(subjects))

        if snap.requests == self._last_requests:
            return
        self._last_requests = list(snap.requests)
        while self._hist_body.count():
            item = self._hist_body.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for req in snap.requests:
            self._hist_body.addWidget(self._build_req_row(req))

    @staticmethod
    def _build_req_row(req: ChildRequestItem) -> QFrame:
        card = QFrame()
        card.setStyleSheet(
            f"background-color: {PALETTE['bg_canvas']}; border-radius: 14px; border: none;"
        )
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(6)

        head = QHBoxLayout()
        kind_text = "Xin thêm giờ" if req.kind == "more_time" else "Báo chặn nhầm"
        subj = f" · {req.subject}" if req.subject else ""
        title = QLabel(f"{kind_text}{subj}")
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setStyleSheet("font-weight: 700;")

        status_map = {
            "pending": ("Đang chờ", PALETTE["bg_soft_amber"], PALETTE["accent_amber"]),
            "approved": ("Đã đồng ý", PALETTE["bg_soft_green"], PALETTE["accent_green"]),
            "denied": ("Chưa đồng ý", PALETTE["bg_soft_rose"], PALETTE["accent_rose"]),
        }
        st_lbl_txt, st_bg, st_fg = status_map.get(
            req.status, (req.status, PALETTE["pill_neutral"], PALETTE["text_secondary"])
        )
        badge = QLabel(st_lbl_txt)
        badge.setStyleSheet(
            f"background-color: {st_bg}; color: {st_fg}; border-radius: 8px; "
            "padding: 3px 10px; font-weight: 700; font-size: 11px;"
        )
        time_lbl = QLabel(req.created_at)
        time_lbl.setStyleSheet(f"color: {PALETTE['text_muted']}; font-size: 11px;")

        head.addWidget(title)
        head.addStretch()
        head.addWidget(time_lbl)
        head.addWidget(badge)
        lay.addLayout(head)

        reason_lbl = QLabel(f"Lý do em chọn: {reason_label(req.reason_code)}")
        reason_lbl.setTextFormat(Qt.TextFormat.PlainText)
        reason_lbl.setWordWrap(True)
        lay.addWidget(reason_lbl)

        if req.response:
            resp = QLabel(f"Phản hồi từ phụ huynh: {req.response}")
            resp.setTextFormat(Qt.TextFormat.PlainText)
            resp.setWordWrap(True)
            resp.setStyleSheet(f"color: {PALETTE['accent_green']};")
            lay.addWidget(resp)

        return card
