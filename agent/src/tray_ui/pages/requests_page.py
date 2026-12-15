"""Tab 3 (Requests & Feedback): NT3 'Xin them gio' and 'Trang nay bi chan nham'."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import AgentSnapshot, ChildRequestItem
from tray_ui.theme import PALETTE


class RequestsPage(QWidget):
    """NT3: Gives the child a voice with tracked parent responses."""

    more_time_submitted = Signal(str, str, int)  # reason_code, note, requested_min
    wrong_block_submitted = Signal(str, str)  # subject, note

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._compact = False

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)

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
        m_desc = QLabel(
            "Gửi lời nhắn tới phụ huynh khi em đang làm dở bài hoặc cần thêm chút thời gian."
        )
        m_desc.setWordWrap(True)
        m_desc.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")

        self._reason_combo = QComboBox()
        self._reason_combo.addItem("Em đang làm bài tập về nhà", "homework")
        self._reason_combo.addItem("Em sắp làm xong việc đang dở", "almost_done")
        self._reason_combo.addItem("Lý do khác", "other")

        self._mins_combo = QComboBox()
        self._mins_combo.addItem("Xin thêm 15 phút", 15)
        self._mins_combo.addItem("Xin thêm 30 phút", 30)

        self._more_note = QTextEdit()
        self._more_note.setPlaceholderText(
            "Lời nhắn gửi phụ huynh (ví dụ: Em làm nốt bài Toán ạ)..."
        )
        self._more_note.setFixedHeight(74)

        self._more_status = QLabel("")
        self._more_status.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 600;")

        more_btn = QPushButton("Gửi xin thêm giờ")
        more_btn.setProperty("class", "PrimaryBtn")
        more_btn.clicked.connect(self._submit_more)

        m_lay.addWidget(m_title)
        m_lay.addWidget(m_desc)
        m_lay.addWidget(self._reason_combo)
        m_lay.addWidget(self._mins_combo)
        m_lay.addWidget(self._more_note)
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
            "hãy báo để phụ huynh xem xét mở lại nhé."
        )
        w_desc.setWordWrap(True)
        w_desc.setStyleSheet(f"color: {PALETTE['text_secondary']}; font-size: 12px;")

        self._subject_input = QLineEdit()
        self._subject_input.setPlaceholderText("Tên trang web hoặc ứng dụng (ví dụ: vio.edu.vn)")

        self._wrong_note = QTextEdit()
        self._wrong_note.setPlaceholderText(
            "Vì sao em nghĩ bị chặn nhầm? (ví dụ: Trang học Tin học của lớp)"
        )
        self._wrong_note.setFixedHeight(74)

        self._wrong_status = QLabel("")
        self._wrong_status.setStyleSheet(f"color: {PALETTE['accent_green']}; font-weight: 600;")

        wrong_btn = QPushButton("Gửi báo chặn nhầm")
        wrong_btn.setProperty("class", "GreenBtn")
        wrong_btn.clicked.connect(self._submit_wrong)

        w_lay.addWidget(w_title)
        w_lay.addWidget(w_desc)
        w_lay.addWidget(self._subject_input)
        w_lay.addWidget(self._wrong_note)
        w_lay.addWidget(self._wrong_status)
        w_lay.addStretch()
        w_lay.addWidget(wrong_btn)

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

    def prefill_wrong_block(self, subject: str) -> None:
        self._subject_input.setText(subject)
        self._wrong_note.setFocus()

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
        reason = str(self._reason_combo.currentData())
        mins = int(self._mins_combo.currentData())
        note = self._more_note.toPlainText().strip()
        self.more_time_submitted.emit(reason, note, mins)
        self._more_note.clear()
        self._more_status.setText("Đã gửi yêu cầu xin thêm giờ tới phụ huynh!")

    def _submit_wrong(self) -> None:
        subj = self._subject_input.text().strip()
        note = self._wrong_note.toPlainText().strip()
        self.wrong_block_submitted.emit(subj, note)
        self._subject_input.clear()
        self._wrong_note.clear()
        self._wrong_status.setText("Đã gửi báo chặn nhầm để phụ huynh kiểm tra!")

    def update_snapshot(self, snap: AgentSnapshot) -> None:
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
        title = QLabel(f"<b>{kind_text}{subj}</b>")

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

        note_lbl = QLabel(f"Lời nhắn của em: {req.note}")
        note_lbl.setWordWrap(True)
        lay.addWidget(note_lbl)

        if req.response:
            resp = QLabel(f"Phản hồi từ phụ huynh: <b>{req.response}</b>")
            resp.setWordWrap(True)
            resp.setStyleSheet(f"color: {PALETTE['accent_green']};")
            lay.addWidget(resp)

        return card
