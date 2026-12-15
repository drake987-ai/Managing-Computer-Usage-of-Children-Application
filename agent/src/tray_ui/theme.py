"""Borderless flat theme, palette, and asset paths for OpenGuard Kids Tray UI."""

from __future__ import annotations

from pathlib import Path

ASSETS_DIR = Path(__file__).resolve().parent / "assets"
MASCOT_BASE_PATH = ASSETS_DIR / "mascot_base.png"
TRAY_ICON_PATH = ASSETS_DIR / "tray_icon.png"
TRAY_ICO_PATH = ASSETS_DIR / "tray_icon.ico"

# Warm, kid-friendly lineless palette inspired by our calico cat mascot
PALETTE = {
    "bg_canvas": "#F6F7F4",
    "bg_sidebar": "#FFFFFF",
    "bg_card": "#FFFFFF",
    "bg_soft_cream": "#FFF4E6",
    "bg_soft_green": "#ECFDF3",
    "bg_soft_blue": "#EFF6FF",
    "bg_soft_amber": "#FEF3C7",
    "bg_soft_rose": "#FFF1F2",
    "text_primary": "#1E293B",
    "text_secondary": "#64748B",
    "text_muted": "#94A3B8",
    "accent_orange": "#F97316",
    "accent_orange_hover": "#EA580C",
    "accent_green": "#16A34A",
    "accent_green_soft": "#22C55E",
    "accent_blue": "#2563EB",
    "accent_amber": "#D97706",
    "accent_rose": "#E11D48",
    "pill_neutral": "#EEF2F6",
    "charcoal": "#334155",
}


def build_app_stylesheet() -> str:
    """Return global borderless QSS stylesheet (no harsh outlines anywhere)."""
    p = PALETTE
    return f"""
    QMainWindow, QDialog, QWidget#RootCanvas {{
        background-color: {p["bg_canvas"]};
        color: {p["text_primary"]};
        font-family: "Segoe UI", "Inter", sans-serif;
        font-size: 13px;
    }}

    QWidget#Sidebar {{
        background-color: {p["bg_sidebar"]};
        border: none;
    }}

    QFrame.FlatCard {{
        background-color: {p["bg_card"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftCreamCard {{
        background-color: {p["bg_soft_cream"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftGreenCard {{
        background-color: {p["bg_soft_green"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftBlueCard {{
        background-color: {p["bg_soft_blue"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftAmberCard {{
        background-color: {p["bg_soft_amber"]};
        border: none;
        border-radius: 18px;
    }}

    QFrame.SoftRoseCard {{
        background-color: {p["bg_soft_rose"]};
        border: none;
        border-radius: 18px;
    }}

    QPushButton.NavButton {{
        background-color: transparent;
        color: {p["text_secondary"]};
        border: none;
        border-radius: 12px;
        padding: 10px 14px;
        text-align: left;
        font-size: 13px;
        font-weight: 600;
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
        font-size: 13px;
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
        font-size: 13px;
    }}

    QPushButton.SecondaryBtn:hover {{
        background-color: #E2E8F0;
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
        background-color: #15803D;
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
        background-color: #FFE4E6;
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
        font-size: 13px;
    }}

    QLineEdit:focus, QTextEdit:focus, QComboBox:focus {{
        background-color: #E8EEF5;
    }}

    QScrollArea {{
        border: none;
        background: transparent;
    }}

    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 4px 0;
    }}

    QScrollBar::handle:vertical {{
        background: #CBD5E1;
        border-radius: 4px;
        min-height: 24px;
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    """
