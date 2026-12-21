"""Borderless calico cat mascot renderer with mood badges and optional per-mood PNG overrides."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QWidget

from tray_ui.models import MascotMood
from tray_ui.theme import ASSETS_DIR, MASCOT_BASE_PATH, PALETTE


class MascotWidget(QWidget):
    """Renders our lineless calico cat mascot scaled smoothly with subtle mood indicators."""

    def __init__(
        self,
        mood: MascotMood = MascotMood.HAPPY,
        size: int = 128,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._mood = mood
        self._base_size = size
        self._pixmaps: dict[str, QPixmap] = {}
        self.setMinimumSize(max(72, size // 2), max(72, size // 2))
        self.setFixedSize(size, size)

    def set_mood(self, mood: MascotMood) -> None:
        if self._mood != mood:
            self._mood = mood
            self.update()

    def _load_pixmap(self, mood: MascotMood) -> QPixmap:
        # Support future per-mood PNG files automatically if placed in assets/
        specific = ASSETS_DIR / f"mascot_{mood.value}.png"
        key = str(specific if specific.exists() else MASCOT_BASE_PATH)
        if key not in self._pixmaps:
            pix = QPixmap(key)
            self._pixmaps[key] = pix
        return self._pixmaps[key]

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)

        w = self.width()
        h = self.height()
        side = min(w, h)
        cx = w / 2.0
        cy = h / 2.0

        # Soft pastel halo behind the lineless mascot (matches mood)
        halo_colors = {
            MascotMood.HAPPY: "#FFF4E6",
            MascotMood.STUDY: "#ECFDF3",
            MascotMood.REMINDER: "#FEF3C7",
            MascotMood.EXPLAIN: "#EFF6FF",
            MascotMood.SLEEPY: "#EEF2FF",
            MascotMood.CELEBRATE: "#FEF9C3",
            MascotMood.STRETCH: "#E0F2FE",
            MascotMood.CHEER: "#FEF3C7",
            MascotMood.WAITING: "#FFF3E0",
            MascotMood.SHIELD: "#E8F9EE",
        }
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(halo_colors.get(self._mood, "#FFF4E6")))
        halo_r = side * 0.45
        painter.drawEllipse(QPointF(cx, cy + side * 0.02), halo_r, halo_r)

        pix = self._load_pixmap(self._mood)
        if not pix.isNull():
            target_side = int(side * 0.84)
            scaled = pix.scaled(
                target_side,
                target_side,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            px = int((w - scaled.width()) / 2)
            py = int((h - scaled.height()) / 2)
            painter.drawPixmap(px, py, scaled)

        # If using base PNG without dedicated mood artwork, draw clean lineless mood accents
        specific_exists = (ASSETS_DIR / f"mascot_{self._mood.value}.png").exists()
        if not specific_exists:
            self._draw_mood_accent(painter, cx, cy, side)

    def _draw_mood_accent(self, painter: QPainter, cx: float, cy: float, side: float) -> None:
        if self._mood == MascotMood.STUDY:
            # Cute round glasses aligned gently over the mascot's eyes
            pen = QPen(QColor("#5C4033"), max(2.0, side * 0.024))
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            r = side * 0.095
            eye_y = cy - side * 0.015
            dx = side * 0.145
            painter.drawEllipse(QPointF(cx - dx, eye_y), r, r)
            painter.drawEllipse(QPointF(cx + dx, eye_y), r, r)
            painter.drawLine(
                QPointF(cx - dx + r, eye_y),
                QPointF(cx + dx - r, eye_y),
            )
        elif self._mood == MascotMood.REMINDER:
            self._draw_corner_pill(painter, side, PALETTE["accent_amber"], "!")
        elif self._mood == MascotMood.EXPLAIN:
            self._draw_corner_pill(painter, side, PALETTE["accent_blue"], "i")
        elif self._mood == MascotMood.SLEEPY:
            self._draw_corner_pill(painter, side, "#6366F1", "☾")
        elif self._mood == MascotMood.CELEBRATE:
            self._draw_corner_pill(painter, side, PALETTE["accent_orange"], "★")

    @staticmethod
    def _draw_corner_pill(painter: QPainter, side: float, bg_hex: str, symbol: str) -> None:
        badge_r = side * 0.13
        bx = side * 0.78
        by = side * 0.20
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(bg_hex))
        painter.drawEllipse(QPointF(bx, by), badge_r, badge_r)
        painter.setPen(QColor("#FFFFFF"))
        font = QFont("Segoe UI", max(8, int(badge_r * 1.1)), QFont.Weight.Bold)
        painter.setFont(font)
        rect = QRectF(bx - badge_r, by - badge_r, badge_r * 2, badge_r * 2)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, symbol)
