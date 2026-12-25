"""Tab 2 (Statistics & Habit Tracker): Weekly/Monthly usage charts, streaks, Top 10 lists."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray_ui.models import (
    AgentSnapshot,
    MascotMood,
    UsageRankItem,
    compute_streak,
    format_minutes_vi,
    streak_badge,
    summarize_period,
)
from tray_ui.theme import PALETTE
from tray_ui.widgets.charts import UsageBarChart, WeeklyStreakRow
from tray_ui.widgets.mascot import MascotWidget


class StatsPage(QWidget):
    """NT5 two-way transparency: child sees weekly/monthly habit tracker & top usage."""

    week_view_requested = Signal()  # D-009 "Xem cả tuần" → child-view web page

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._days = 7
        self._compact = False
        self._share_top_apps = True
        self._share_top_domains = True
        self._last_snap: AgentSnapshot | None = None
        self._last_ranks: tuple[bool, bool, list[UsageRankItem], list[UsageRankItem]] | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)

        # Top Banner: Mascot Celebrate + Weekly Streak Row
        banner = QFrame()
        banner.setProperty("class", "FlatCard")
        self._banner_grid = QGridLayout(banner)
        self._banner_grid.setContentsMargins(22, 18, 22, 18)
        self._banner_grid.setSpacing(16)

        left = QHBoxLayout()
        left.setSpacing(14)
        self._mascot = MascotWidget(MascotMood.CELEBRATE, size=94)
        left.addWidget(self._mascot)
        title_col = QVBoxLayout()
        self._streak_lbl = QLabel("Chuỗi giữ nhịp: 0 ngày")
        self._streak_lbl.setStyleSheet("font-size: 20px; font-weight: 800;")
        self._badge_lbl = QLabel("")
        self._badge_lbl.setStyleSheet(
            f"color: {PALETTE['accent_orange']}; font-weight: 700; font-size: 12px;"
        )
        sub = QLabel("Cùng bộ số liệu với ba mẹ — tự xem thói quen mỗi tuần & tháng.")
        sub.setWordWrap(True)
        sub.setProperty("role", "secondary")
        title_col.addWidget(self._streak_lbl)
        title_col.addWidget(self._badge_lbl)
        title_col.addWidget(sub)
        left.addLayout(title_col, 1)

        self._left_wrap = QWidget()
        self._left_wrap.setLayout(left)

        self._streak_row = WeeklyStreakRow()
        self._streak_row.setMinimumWidth(260)

        self._banner_grid.addWidget(self._left_wrap, 0, 0)
        self._banner_grid.addWidget(self._streak_row, 0, 1)
        self._banner_grid.setColumnStretch(0, 1)
        self._banner_grid.setColumnStretch(1, 1)
        root.addWidget(banner)

        # Period switch (7 days vs 30 days) + Summary KPI cards
        filter_row = QHBoxLayout()
        filter_lbl = QLabel("Thống kê theo:")
        filter_lbl.setStyleSheet("font-weight: 700;")
        self._btn_7d = QPushButton("7 ngày (Tuần)")
        self._btn_7d.setProperty("class", "ChipBtn")
        self._btn_7d.clicked.connect(lambda: self._set_period(7))

        self._btn_30d = QPushButton("30 ngày (Tháng)")
        self._btn_30d.setProperty("class", "ChipBtn")
        self._btn_30d.clicked.connect(lambda: self._set_period(30))

        # D-009: the full week/month report + rule log live on the child-view web page.
        self._btn_week_web = QPushButton("Xem cả tuần trên trang web")
        self._btn_week_web.setProperty("class", "ChipBtn")
        self._btn_week_web.setToolTip(
            "Mở trang xem của em trên trình duyệt (cùng số liệu bố mẹ xem). Link dùng 1 lần."
        )
        self._btn_week_web.clicked.connect(self.week_view_requested.emit)

        filter_row.addWidget(filter_lbl)
        filter_row.addWidget(self._btn_7d)
        filter_row.addWidget(self._btn_30d)
        filter_row.addStretch()
        filter_row.addWidget(self._btn_week_web)
        root.addLayout(filter_row)

        self._kpi_grid = QGridLayout()
        self._kpi_grid.setSpacing(12)
        self._kpi_study = self._make_kpi_card("SoftGreenCard", "Tổng giờ Học tập", "0 phút")
        self._kpi_ent = self._make_kpi_card("SoftCreamCard", "Giải trí & Khác", "0 phút")
        self._kpi_target = self._make_kpi_card("SoftBlueCard", "Ngày giữ đúng hạn mức", "0 / 7")
        self._kpi_avg = self._make_kpi_card("FlatCard", "Trung bình mỗi ngày", "0 phút")
        self._place_kpis()
        root.addLayout(self._kpi_grid)

        # Chart card
        chart_card = QFrame()
        chart_card.setProperty("class", "FlatCard")
        c_lay = QVBoxLayout(chart_card)
        c_lay.setContentsMargins(20, 18, 20, 18)
        c_lay.setSpacing(10)

        ch_head = QHBoxLayout()
        ch_title = QLabel("Biểu đồ thời lượng sử dụng")
        ch_title.setStyleSheet("font-size: 15px; font-weight: 800;")
        legend = QLabel(
            f"<span style='color:{PALETTE['accent_green_soft']}'>●</span> Học tập &nbsp;&nbsp;"
            "<span style='color:#60A5FA'>●</span> Giải trí &nbsp;&nbsp;"
            f"<span style='color:{PALETTE['accent_orange']}'>●</span> Giải trí (ngày vượt hạn mức)"
        )
        legend.setStyleSheet("font-size: 12px;")
        ch_head.addWidget(ch_title)
        ch_head.addStretch()
        ch_head.addWidget(legend)
        c_lay.addLayout(ch_head)

        self._chart = UsageBarChart()
        c_lay.addWidget(self._chart)
        root.addWidget(chart_card)

        # Top Apps & Top Domains (NT2: second-level domain only, no full URLs)
        self._rank_grid = QGridLayout()
        self._rank_grid.setSpacing(16)
        self._apps_card, self._apps_lay = self._make_rank_card("Top ứng dụng đã dùng")
        self._domains_card, self._domains_lay = self._make_rank_card(
            "Top tên miền đã truy cập (chỉ tên miền chính)"
        )
        self._rank_grid.addWidget(self._apps_card, 0, 0)
        self._rank_grid.addWidget(self._domains_card, 0, 1)
        root.addLayout(self._rank_grid)
        root.addStretch()

        self._refresh_chip_styles()

    @staticmethod
    def _make_kpi_card(css_class: str, label: str, val: str) -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setProperty("class", css_class)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(4)
        lbl = QLabel(label)
        lbl.setProperty("role", "secondary")
        lbl.setStyleSheet("font-weight: 600;")
        val_lbl = QLabel(val)
        val_lbl.setStyleSheet("font-size: 18px; font-weight: 800;")
        lay.addWidget(lbl)
        lay.addWidget(val_lbl)
        return card, val_lbl

    @staticmethod
    def _make_rank_card(title: str) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setProperty("class", "FlatCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)
        t = QLabel(title)
        t.setWordWrap(True)
        t.setStyleSheet("font-size: 15px; font-weight: 800;")
        lay.addWidget(t)
        body = QVBoxLayout()
        body.setSpacing(8)
        lay.addLayout(body)
        return card, body

    def _place_kpis(self) -> None:
        cards = [self._kpi_study[0], self._kpi_ent[0], self._kpi_target[0], self._kpi_avg[0]]
        for c in cards:
            self._kpi_grid.removeWidget(c)
        cols = 2 if self._compact else 4
        for idx, card in enumerate(cards):
            self._kpi_grid.addWidget(card, idx // cols, idx % cols)

    def set_compact_mode(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        self._banner_grid.removeWidget(self._streak_row)
        self._rank_grid.removeWidget(self._apps_card)
        self._rank_grid.removeWidget(self._domains_card)

        if compact:
            self._banner_grid.addWidget(self._streak_row, 1, 0)
            self._rank_grid.addWidget(self._apps_card, 0, 0)
            self._rank_grid.addWidget(self._domains_card, 1, 0)
        else:
            self._banner_grid.addWidget(self._streak_row, 0, 1)
            self._rank_grid.addWidget(self._apps_card, 0, 0)
            self._rank_grid.addWidget(self._domains_card, 0, 1)
        self._place_kpis()

    def _set_period(self, days: int) -> None:
        self._days = days
        self._refresh_chip_styles()
        if self._last_snap is not None:
            self.update_snapshot(self._last_snap)

    def _refresh_chip_styles(self) -> None:
        self._btn_7d.setProperty("active", "true" if self._days == 7 else "false")
        self._btn_30d.setProperty("active", "true" if self._days == 30 else "false")
        for b in (self._btn_7d, self._btn_30d):
            b.style().unpolish(b)
            b.style().polish(b)

    def set_privacy_prefs(self, share_top_apps: bool, share_top_domains: bool) -> None:
        self._share_top_apps = bool(share_top_apps)
        self._share_top_domains = bool(share_top_domains)
        self._last_ranks = None
        if self._last_snap is not None:
            self.update_snapshot(self._last_snap)

    def update_snapshot(self, snap: AgentSnapshot) -> None:
        self._last_snap = snap
        streak = compute_streak(snap.daily_history)
        self._streak_lbl.setText(f"Chuỗi giữ nhịp: {streak} ngày liên tiếp")
        badge = streak_badge(streak)
        if badge is not None:
            self._badge_lbl.setText(f"★ Huy hiệu: {badge[0]} ({badge[1]})")
            self._mascot.set_mood(MascotMood.CELEBRATE)
        else:
            self._badge_lbl.setText("Giữ đúng giờ 3 ngày liên tiếp để mở huy hiệu đầu tiên.")
            self._mascot.set_mood(MascotMood.CHEER)
        self._streak_row.set_days(snap.daily_history)

        window = snap.daily_history[-self._days :]
        self._chart.set_stats(window)

        summary = summarize_period(snap.daily_history, self._days)
        self._kpi_study[1].setText(format_minutes_vi(summary["study_min"]))
        self._kpi_ent[1].setText(
            format_minutes_vi(summary["entertainment_min"] + summary["other_min"])
        )
        self._kpi_target[1].setText(f"{summary['on_target_days']} / {summary['days']} ngày")

        # Week-over-week comparison using guaranteed screen-time totals
        prev_window = snap.daily_history[-(self._days * 2) : -self._days]
        if prev_window:
            prev_total = sum(d.total_min for d in prev_window)
            diff = summary["total_min"] - prev_total
            sign = "+" if diff > 0 else ""
            pct = f" ({sign}{round(diff * 100 / prev_total)}%)" if prev_total > 0 else ""
            self._kpi_avg[1].setText(f"{summary['avg_min']}p/ngày · {sign}{diff}p{pct}")
        else:
            self._kpi_avg[1].setText(f"{summary['avg_min']} phút/ngày")

        ranks = (self._share_top_apps, self._share_top_domains, snap.top_apps, snap.top_domains)
        if ranks != self._last_ranks:
            self._last_ranks = (
                self._share_top_apps,
                self._share_top_domains,
                list(snap.top_apps),
                list(snap.top_domains),
            )
            if self._share_top_apps:
                self._populate_rank_list(self._apps_lay, snap.top_apps)
            else:
                self._populate_hidden_box(
                    self._apps_lay,
                    "Em đang chọn ẩn bảng xếp hạng ứng dụng. Bật lại ở tab Minh bạch nếu muốn xem.",
                )
            if self._share_top_domains:
                self._populate_rank_list(self._domains_lay, snap.top_domains)
            else:
                self._populate_hidden_box(
                    self._domains_lay,
                    (
                        "Em đang chọn ẩn bảng xếp hạng trang web. "
                        "Bật lại ở tab Minh bạch nếu muốn xem."
                    ),
                )

    @staticmethod
    def _populate_hidden_box(layout: QVBoxLayout, message: str) -> None:
        while layout.count():
            it = layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        lbl = QLabel(message)
        lbl.setWordWrap(True)
        lbl.setProperty("role", "muted")
        lbl.setStyleSheet("padding: 8px 4px;")
        layout.addWidget(lbl)

    @staticmethod
    def _populate_rank_list(layout: QVBoxLayout, items: list[UsageRankItem]) -> None:
        while layout.count():
            it = layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()

        for idx, item in enumerate(items[:10], start=1):
            row = QFrame()
            row.setProperty("role", "rank_row")
            r_lay = QHBoxLayout(row)
            r_lay.setContentsMargins(12, 8, 12, 8)
            r_lay.setAlignment(Qt.AlignmentFlag.AlignVCenter)

            num = QLabel(f"#{idx}")
            num.setFixedWidth(28)
            num.setStyleSheet(f"color: {PALETTE['accent_orange']}; font-weight: 800;")
            name = QLabel(item.name)
            name.setTextFormat(Qt.TextFormat.PlainText)
            name.setStyleSheet("font-weight: 700;")
            cat = QLabel(item.category)
            cat.setProperty("role", "cat_pill")
            mins = QLabel(f"{item.minutes}p")
            mins.setStyleSheet("font-weight: 700;")

            r_lay.addWidget(num)
            r_lay.addWidget(name, 1)
            r_lay.addWidget(cat)
            r_lay.addWidget(mins)
            layout.addWidget(row)
