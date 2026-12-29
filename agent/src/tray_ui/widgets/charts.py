"""Custom lineless charts & schedule widgets drawn smoothly with QPainter."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontMetricsF, QMouseEvent, QPainter, QPen
from PySide6.QtWidgets import QToolTip, QWidget

from tray_ui.models import DailyStat, WarningStage, format_duration_mmss
from tray_ui.theme import PALETTE


def stack_lines(rect: QRectF, first_h: float, second_h: float) -> tuple[QRectF, QRectF]:
    """Two full-width lines, one under the other, centred together inside ``rect``."""
    top = rect.center().y() - (first_h + second_h) / 2
    return (
        QRectF(rect.left(), top, rect.width(), first_h),
        QRectF(rect.left(), top + first_h, rect.width(), second_h),
    )


class CircularQuotaRing(QWidget):
    """Lineless circular countdown ring for remaining screen time."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._remaining_sec = 0
        self._total_sec = 90 * 60
        self._stage = WarningStage.NONE
        self._is_locked = False
        self.setMinimumSize(148, 148)

    def set_data(
        self,
        remaining_sec: int,
        total_min: int,
        stage: WarningStage,
        is_locked: bool,
    ) -> None:
        self._remaining_sec = max(0, remaining_sec)
        self._total_sec = max(60, total_min * 60)
        self._stage = stage
        self._is_locked = is_locked
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        size = min(w, h) - 18
        rect = QRectF((w - size) / 2.0, (h - size) / 2.0, size, size)
        stroke = max(10.0, size * 0.10)

        # Background track
        track_pen = QPen(QColor("#EDF2F7"), stroke, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(track_pen)
        painter.drawArc(rect, 0, 360 * 16)

        # Foreground arc
        ratio = 0.0 if self._is_locked else min(1.0, self._remaining_sec / self._total_sec)
        if self._stage in (WarningStage.LOCKED, WarningStage.GRACE_60S, WarningStage.MIN_1):
            arc_color = PALETTE["accent_rose"]
        elif self._stage in (WarningStage.MIN_5, WarningStage.MIN_10):
            arc_color = PALETTE["accent_orange"]
        else:
            arc_color = PALETTE["accent_green_soft"]

        if ratio > 0:
            fg_pen = QPen(
                QColor(arc_color),
                stroke,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
            )
            painter.setPen(fg_pen)
            painter.drawArc(rect, 90 * 16, int(-ratio * 360 * 16))

        # Center text: two lines stacked by their real height, so they never overlap
        painter.setPen(QColor(PALETTE["text_primary"]))
        main_font = QFont("Segoe UI", max(14, int(size * 0.16)), QFont.Weight.Bold)
        sub_font = QFont("Segoe UI", max(9, int(size * 0.075)))
        main_rect, sub_rect = stack_lines(
            rect, QFontMetricsF(main_font).height(), QFontMetricsF(sub_font).height()
        )
        painter.setFont(main_font)
        center_text = "Đã khóa" if self._is_locked else format_duration_mmss(self._remaining_sec)
        painter.drawText(
            main_rect,
            Qt.AlignmentFlag.AlignCenter,
            center_text,
        )

        painter.setPen(QColor(PALETTE["text_secondary"]))
        painter.setFont(sub_font)
        sub_text = "hết giờ hôm nay" if self._is_locked else "còn lại hôm nay"
        painter.drawText(
            sub_rect,
            Qt.AlignmentFlag.AlignCenter,
            sub_text,
        )


class ScheduleStripWidget(QWidget):
    """Visualizes today's 48 half-hour slots (row of the 7x48 weekly matrix)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._slots: list[int] = [1 if 14 <= i <= 40 else 0 for i in range(48)]
        self._current_slot = 18
        self.setMinimumHeight(54)
        self.setMaximumHeight(64)

    def set_schedule(self, slots: list[int], current_slot: int) -> None:
        if len(slots) == 48:
            self._slots = list(slots)
        self._current_slot = max(0, min(47, current_slot))
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w = self.width()
        pad_x = 4.0
        gap = 2.0
        slot_w = max(2.0, (w - pad_x * 2 - gap * 47) / 48.0)
        bar_y = 8.0
        bar_h = 22.0

        for idx, allowed in enumerate(self._slots):
            x = pad_x + idx * (slot_w + gap)
            is_now = idx == self._current_slot
            if is_now:
                color = QColor(PALETTE["accent_orange"])
            elif allowed:
                color = QColor("#86EFAC")
            else:
                color = QColor("#E2E8F0")

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(color)
            y_offset = -3.0 if is_now else 0.0
            h_offset = 6.0 if is_now else 0.0
            painter.drawRoundedRect(
                QRectF(x, bar_y + y_offset, slot_w, bar_h + h_offset),
                min(4.0, slot_w / 2.0),
                min(4.0, slot_w / 2.0),
            )

        # Hour labels
        painter.setPen(QColor(PALETTE["text_muted"]))
        painter.setFont(QFont("Segoe UI", 9))
        markers = [
            (0, "00:00"),
            (14, "07:00"),
            (24, "12:00"),
            (36, "18:00"),
            (41, "20:30"),
            (47, "24:00"),
        ]
        for slot_idx, label in markers:
            x = pad_x + slot_idx * (slot_w + gap)
            align = Qt.AlignmentFlag.AlignLeft
            if slot_idx == 47:
                align = Qt.AlignmentFlag.AlignRight
                x = w - 42
            painter.drawText(QRectF(x, bar_y + bar_h + 6, 40, 18), align, label)


class UsageBarChart(QWidget):
    """Responsive stacked bar chart (Study vs Entertainment/Other) for 7-day & 30-day tracker."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._stats: list[DailyStat] = []
        self._bar_rects: list[tuple[QRectF, DailyStat]] = []
        self.setMinimumHeight(210)
        self.setMouseTracking(True)

    def set_stats(self, stats: list[DailyStat]) -> None:
        self._stats = list(stats)
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        self._bar_rects.clear()

        if not self._stats:
            return

        w, h = self.width(), self.height()
        left, right, top, bottom = 38.0, 12.0, 18.0, 30.0
        plot_w = max(40.0, w - left - right)
        plot_h = max(40.0, h - top - bottom)

        max_val = max(
            [d.total_min for d in self._stats] + [d.quota_min for d in self._stats] + [60]
        )
        # Round max up to multiple of 30
        max_y = ((max_val + 29) // 30) * 30

        # Subtle horizontal guide lines (no borders)
        painter.setFont(QFont("Segoe UI", 9))
        for step in (0, max_y // 2, max_y):
            y = top + plot_h - (step / max_y) * plot_h
            painter.setPen(QPen(QColor("#EDF2F7"), 1.0))
            painter.drawLine(QPointF(left, y), QPointF(left + plot_w, y))
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.drawText(
                QRectF(0, y - 9, left - 6, 18), Qt.AlignmentFlag.AlignRight, f"{step}p"
            )

        n = len(self._stats)
        step_x = plot_w / n
        bar_w = max(4.0, min(28.0, step_x * 0.58))

        for i, day in enumerate(self._stats):
            cx = left + (i + 0.5) * step_x
            bx = cx - bar_w / 2.0

            ent_h = (day.non_study_min / max_y) * plot_h
            study_h = (day.study_min / max_y) * plot_h
            base_y = top + plot_h

            painter.setPen(Qt.PenStyle.NoPen)
            # Bottom segment: entertainment/other (orange when the day went over quota, D-017)
            ent_color = PALETTE["accent_orange"] if not day.within_limit else "#60A5FA"
            if ent_h > 0:
                painter.setBrush(QColor(ent_color))
                painter.drawRoundedRect(QRectF(bx, base_y - ent_h, bar_w, ent_h), 4.0, 4.0)

            # Top segment: study time (green)
            if study_h > 0:
                painter.setBrush(QColor(PALETTE["accent_green_soft"]))
                painter.drawRoundedRect(
                    QRectF(bx, base_y - ent_h - study_h - 1.5, bar_w, study_h),
                    4.0,
                    4.0,
                )

            full_rect = QRectF(bx - 2, top, bar_w + 4, plot_h)
            self._bar_rects.append((full_rect, day))

            # X-axis labels (all for <=10 days, every 5th for 30 days)
            if n <= 10 or i in (0, n - 1) or i % 5 == 0:
                lbl = day.weekday_label if n <= 10 else day.date_str[5:]
                painter.setPen(QColor(PALETTE["text_muted"]))
                painter.drawText(
                    QRectF(cx - 22, top + plot_h + 6, 44, 18),
                    Qt.AlignmentFlag.AlignCenter,
                    lbl,
                )

    def mouseMoveEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        pos = event.position()
        for rect, day in self._bar_rects:
            if rect.contains(pos):
                status = "Đạt mục tiêu" if day.within_limit else "Vượt hạn mức trong ngày"
                tip = (
                    f"{day.date_str} ({day.weekday_label})\n"
                    f"Học tập: {day.study_min} phút\n"
                    f"Giải trí & Khác: {day.non_study_min} phút\n"
                    f"Tổng: {day.total_min}/{day.quota_min} phút\n"
                    f"Trạng thái: {status}"
                )
                QToolTip.showText(event.globalPosition().toPoint(), tip, self)
                return
        QToolTip.hideText()


class WeeklyStreakRow(QWidget):
    """7-day habit streak pills inspired by clean flat trackers (Mon-Sun)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._days: list[DailyStat] = []
        self.setMinimumHeight(64)

    def set_days(self, days: list[DailyStat]) -> None:
        self._days = days[-7:]
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        if not self._days:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w = self.width()
        count = len(self._days)
        cell_w = w / count
        circle_d = min(34.0, cell_w * 0.65)

        for i, day in enumerate(self._days):
            cx = (i + 0.5) * cell_w
            cy = 20.0
            ok = day.within_limit
            bg = QColor(PALETTE["accent_green_soft"] if ok else PALETTE["bg_soft_amber"])
            fg = QColor("#FFFFFF" if ok else PALETTE["accent_amber"])

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(bg)
            painter.drawEllipse(QPointF(cx, cy), circle_d / 2.0, circle_d / 2.0)

            painter.setPen(fg)
            painter.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
            symbol = "✓" if ok else "!"
            painter.drawText(
                QRectF(cx - circle_d / 2.0, cy - circle_d / 2.0, circle_d, circle_d),
                Qt.AlignmentFlag.AlignCenter,
                symbol,
            )

            painter.setPen(QColor(PALETTE["text_secondary"]))
            painter.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
            painter.drawText(
                QRectF(cx - 18, cy + circle_d / 2.0 + 4, 36, 18),
                Qt.AlignmentFlag.AlignCenter,
                day.weekday_label,
            )
