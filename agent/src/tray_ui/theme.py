"""Borderless flat theme, Light QPalette lock, and asset paths for OpenGuard Kids Tray UI."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PySide6.QtGui import QPalette

ASSETS_DIR = Path(__file__).resolve().parent / "assets"
MASCOT_BASE_PATH = ASSETS_DIR / "mascot_base.png"
TRAY_ICON_PATH = ASSETS_DIR / "tray_icon.png"
TRAY_ICO_PATH = ASSETS_DIR / "tray_icon.ico"
CHECK_ICON_PATH = ASSETS_DIR / "check.png"

# High-contrast warm, kid-friendly lineless palette (WCAG AA compliant on light surfaces)
PALETTE = {
    "bg_canvas": "#F4F6F2",
    "bg_sidebar": "#FFFFFF",
    "bg_card": "#FFFFFF",
    "bg_soft_cream": "#FFF3E0",
    "bg_soft_green": "#E8F9EE",
    "bg_soft_blue": "#EBF3FF",
    "bg_soft_amber": "#FEF0C7",
    "bg_soft_rose": "#FFE9EC",
    "text_primary": "#0F172A",
    "text_secondary": "#334155",
    "text_muted": "#475569",
    "accent_orange": "#EA580C",
    "accent_orange_hover": "#C2410C",
    "accent_green": "#15803D",
    "accent_green_soft": "#16A34A",
    "accent_blue": "#1D4ED8",
    "accent_amber": "#B45309",
    "accent_rose": "#BE123C",
    "pill_neutral": "#E8EDF3",
    "charcoal": "#1E293B",
}


DARK_PALETTE = {
    "bg_canvas": "#0F172A",
    "bg_sidebar": "#1E293B",
    "bg_card": "#1E293B",
    "bg_soft_cream": "#3B2A1A",
    "bg_soft_green": "#143326",
    "bg_soft_blue": "#1A2D4A",
    "bg_soft_amber": "#3D2E12",
    "bg_soft_rose": "#3F1D28",
    "text_primary": "#F1F5F9",
    "text_secondary": "#CBD5E1",
    "text_muted": "#94A3B8",
    "accent_orange": "#FB923C",
    "accent_orange_hover": "#FDBA74",
    "accent_green": "#4ADE80",
    "accent_green_soft": "#22C55E",
    "accent_blue": "#60A5FA",
    "accent_amber": "#FBBF24",
    "accent_rose": "#FB7185",
    "pill_neutral": "#334155",
    "charcoal": "#0F172A",
}

FONT_SIZE_MAP = {"small": 12, "medium": 13, "large": 15}


def _build_palette(p: dict[str, str]) -> QPalette:
    from PySide6.QtGui import QColor, QPalette

    pal = QPalette()
    bg = QColor(p["bg_canvas"])
    card = QColor(p["bg_card"])
    text = QColor(p["text_primary"])
    muted = QColor(p["text_muted"])
    pill = QColor(p["pill_neutral"])
    accent = QColor(p["accent_orange"])

    pal.setColor(QPalette.ColorRole.Window, bg)
    pal.setColor(QPalette.ColorRole.WindowText, text)
    pal.setColor(QPalette.ColorRole.Base, card)
    pal.setColor(QPalette.ColorRole.AlternateBase, pill)
    pal.setColor(QPalette.ColorRole.Text, text)
    pal.setColor(QPalette.ColorRole.Button, pill)
    pal.setColor(QPalette.ColorRole.ButtonText, text)
    pal.setColor(QPalette.ColorRole.BrightText, QColor("#FFFFFF"))
    pal.setColor(QPalette.ColorRole.Highlight, accent)
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(p["charcoal"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor("#FFFFFF"))
    pal.setColor(QPalette.ColorRole.PlaceholderText, muted)
    return pal


def build_light_palette() -> QPalette:
    """Force an explicit light QPalette so Windows Dark Mode cannot invert label/menu text."""
    return _build_palette(PALETTE)


def build_dark_palette() -> QPalette:
    """Explicit high-contrast dark QPalette when the user selects Dark Mode in Settings."""
    return _build_palette(DARK_PALETTE)


def build_app_stylesheet(theme: str = "light", font_size: str = "medium") -> str:
    """Return global borderless QSS stylesheet for Light/Dark and 3 font sizes."""
    p = DARK_PALETTE if theme == "dark" else PALETTE
    fs = FONT_SIZE_MAP.get(font_size, 13)
    hover_neutral = "#475569" if theme == "dark" else "#DCE3EC"
    menu_border = "#334155" if theme == "dark" else "#E2E8F0"
    return f"""
    QMainWindow, QDialog, QWidget#RootCanvas, QWidget#ScrollHolder {{
        background-color: {p["bg_canvas"]};
        color: {p["text_primary"]};
        font-family: "Segoe UI", "Inter", sans-serif;
        font-size: {fs}px;
    }}

    QLabel, QCheckBox, QRadioButton {{
        color: {p["text_primary"]};
        background-color: transparent;
    }}

    QCheckBox {{
        spacing: 8px;
    }}

    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border: 2px solid {p["text_muted"]};
        border-radius: 5px;
        background-color: {p["bg_card"]};
    }}

    QCheckBox::indicator:checked {{
        border-color: #15803D;
        background-color: #15803D;
        image: url("{CHECK_ICON_PATH.as_posix()}");
    }}

    QCheckBox::indicator:disabled {{
        border-color: #94A3B8;
        background-color: {p["pill_neutral"]};
    }}

    QCheckBox:disabled {{
        color: {p["text_muted"]};
    }}

    QLabel[role="secondary"] {{
        color: {p["text_secondary"]};
        font-size: {max(11, fs - 1)}px;
    }}

    QLabel[role="muted"] {{
        color: {p["text_muted"]};
        font-size: {max(11, fs - 1)}px;
    }}

    QLabel#SidebarTimer {{
        background-color: {p["bg_soft_cream"]};
        color: {p["accent_orange_hover"]};
        border-radius: 12px;
        padding: 10px 8px;
        font-weight: 800;
        font-size: {max(11, fs - 1)}px;
    }}

    QFrame[role="rank_row"] {{
        background-color: {p["bg_canvas"]};
        border-radius: 12px;
        border: none;
    }}

    QLabel[role="cat_pill"] {{
        background-color: {p["bg_card"]};
        color: {p["text_secondary"]};
        border-radius: 8px;
        padding: 2px 8px;
        font-size: 11px;
    }}

    QWidget#Sidebar {{
        background-color: {p["bg_sidebar"]};
        color: {p["text_primary"]};
        border: none;
    }}

    QFrame.FlatCard {{
        background-color: {p["bg_card"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftCreamCard {{
        background-color: {p["bg_soft_cream"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftGreenCard {{
        background-color: {p["bg_soft_green"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftBlueCard {{
        background-color: {p["bg_soft_blue"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftAmberCard {{
        background-color: {p["bg_soft_amber"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftRoseCard {{
        background-color: {p["bg_soft_rose"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 18px;
    }}

    QPushButton {{
        color: {p["text_primary"]};
    }}

    QPushButton.NavButton {{
        background-color: transparent;
        color: {p["text_secondary"]};
        border: none;
        border-radius: 12px;
        padding: 10px 14px;
        text-align: left;
        font-size: {fs}px;
        font-weight: 600;
    }}

    QPushButton.NavButton[compact="true"] {{
        text-align: center;
        padding: 10px 4px;
        font-size: 15px;
    }}

    QPushButton.NavButton:hover {{
        background-color: {p["pill_neutral"]};
        color: {p["text_primary"]};
    }}

    QPushButton.NavButton[active="true"] {{
        background-color: {p["bg_soft_cream"]};
        color: {p["accent_orange_hover"]};
        font-weight: 700;
    }}

    QPushButton.PrimaryBtn {{
        background-color: {p["accent_orange"]};
        color: #FFFFFF;
        border: none;
        border-radius: 12px;
        padding: 10px 18px;
        font-weight: 700;
        font-size: {fs}px;
    }}

    QPushButton.PrimaryBtn:hover {{
        background-color: {p["accent_orange_hover"]};
    }}

    QPushButton.SecondaryBtn {{
        background-color: {p["pill_neutral"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 12px;
        padding: 10px 16px;
        font-weight: 600;
        font-size: {fs}px;
    }}

    QPushButton.SecondaryBtn:hover {{
        background-color: {hover_neutral};
    }}

    QPushButton.GreenBtn {{
        background-color: {p["accent_green"]};
        color: #FFFFFF;
        border: none;
        border-radius: 12px;
        padding: 10px 18px;
        font-weight: 700;
    }}

    QPushButton.GreenBtn:hover {{
        background-color: #166534;
    }}

    QPushButton.GreenBtn:disabled,
    QPushButton.PrimaryBtn:disabled,
    QPushButton.SecondaryBtn:disabled {{
        background-color: #CBD5E1;
        color: #475569;
    }}

    QPushButton.DangerSoftBtn {{
        background-color: {p["bg_soft_rose"]};
        color: {p["accent_rose"]};
        border: none;
        border-radius: 12px;
        padding: 10px 16px;
        font-weight: 700;
    }}

    QPushButton.DangerSoftBtn:hover {{
        background-color: #FECDD3;
    }}

    QPushButton.ChipBtn {{
        background-color: {p["pill_neutral"]};
        color: {p["text_secondary"]};
        border: none;
        border-radius: 14px;
        padding: 6px 14px;
        font-weight: 600;
    }}

    QPushButton.ChipBtn[active="true"] {{
        background-color: {p["charcoal"]};
        color: #FFFFFF;
    }}

    QLineEdit, QTextEdit, QComboBox {{
        background-color: {p["pill_neutral"]};
        color: {p["text_primary"]};
        border: none;
        border-radius: 12px;
        padding: 10px 12px;
        font-size: {fs}px;
    }}

    QLineEdit:focus, QTextEdit:focus, QComboBox:focus {{
        background-color: {hover_neutral};
        color: {p["text_primary"]};
    }}

    QComboBox::drop-down {{
        border: none;
        width: 26px;
        background: transparent;
    }}

    QComboBox QAbstractItemView {{
        background-color: {p["bg_card"]};
        color: {p["text_primary"]};
        selection-background-color: {p["bg_soft_cream"]};
        selection-color: {p["accent_orange_hover"]};
        border: 1px solid {menu_border};
        border-radius: 10px;
        padding: 4px;
        outline: 0;
    }}

    QMenu {{
        background-color: {p["bg_card"]};
        color: {p["text_primary"]};
        border: 1px solid {menu_border};
        border-radius: 10px;
        padding: 6px;
    }}

    QMenu::item {{
        padding: 7px 16px;
        border-radius: 6px;
        color: {p["text_primary"]};
    }}

    QMenu::item:selected {{
        background-color: {p["bg_soft_cream"]};
        color: {p["accent_orange_hover"]};
    }}

    QMenu::item:disabled {{
        color: {p["text_muted"]};
    }}

    QMenu::separator {{
        height: 1px;
        background: #E2E8F0;
        margin: 4px 8px;
    }}

    QToolTip {{
        background-color: {p["charcoal"]};
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12px;
    }}

    QMessageBox {{
        background-color: {p["bg_card"]};
        color: {p["text_primary"]};
    }}

    QScrollArea, QScrollArea > QWidget > QWidget {{
        border: none;
        background-color: {p["bg_canvas"]};
        color: {p["text_primary"]};
    }}

    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 4px 0;
    }}

    QScrollBar::handle:vertical {{
        background: #94A3B8;
        border-radius: 4px;
        min-height: 24px;
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    """
