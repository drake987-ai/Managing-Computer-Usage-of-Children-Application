"""Tray widgets drawn for real, offscreen. Skipped where PySide6 is not installed (server venv)."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QRectF  # noqa: E402
from PySide6.QtGui import QColor  # noqa: E402
from PySide6.QtWidgets import QApplication, QCheckBox  # noqa: E402

from tray_ui.theme import build_app_stylesheet  # noqa: E402
from tray_ui.widgets import popups  # noqa: E402
from tray_ui.widgets.charts import stack_lines  # noqa: E402


@pytest.fixture
def app() -> QApplication:
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setStyleSheet(build_app_stylesheet())
    return app


def _settle(app: QApplication) -> None:
    for _ in range(5):
        app.processEvents()


def test_terms_must_be_scrolled_before_agreeing(app: QApplication) -> None:
    """NT1: mở hộp thoại chưa cuộn thì chưa đồng ý được; cuộn đến cuối mới mở khóa."""
    dlg = popups.ConsentDialog()
    dlg.show()
    _settle(app)
    bar = dlg._terms_box.verticalScrollBar()
    assert bar.maximum() > 0
    assert not dlg._cb_agree.isEnabled() and not dlg._accept_btn.isEnabled()

    bar.setValue(bar.maximum() // 2)
    assert not dlg._cb_agree.isEnabled()

    bar.setValue(bar.maximum())
    assert dlg._cb_agree.isEnabled() and not dlg._accept_btn.isEnabled()
    dlg._cb_agree.setChecked(True)
    assert dlg._accept_btn.isEnabled()
    dlg.close()


def test_short_terms_do_not_trap_the_child(
    app: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NT1: văn bản vừa khung, không có gì để cuộn, thì vẫn đồng ý được."""
    monkeypatch.setattr(popups, "TERMS_AND_PRIVACY_TEXT", "Một dòng.")
    dlg = popups.ConsentDialog()
    dlg.show()
    _settle(app)
    assert dlg._cb_agree.isEnabled()
    dlg.close()


def test_accept_button_shows_an_ampersand(app: QApplication) -> None:
    """NT1: nút ghi "Đồng ý & Bắt đầu"; một dấu "&" đơn bị Qt hiểu là phím tắt."""
    assert popups.ConsentDialog()._accept_btn.text() == "Đồng ý && Bắt đầu"


def test_unchecked_box_has_a_visible_frame(app: QApplication) -> None:
    """NT1: ô chưa tích vẫn có khung nhìn rõ trên nền trắng."""
    box = QCheckBox("Em đã đọc")
    box.show()
    _settle(app)
    image = box.grab().toImage()
    y = image.height() // 2
    darkest = min(QColor(image.pixel(x, y)).lightness() for x in range(8))
    assert darkest < 140
    box.close()


def test_ring_lines_do_not_overlap() -> None:
    """F1-4: số giờ còn lại và dòng chú thích nằm trên hai dòng riêng, trong vòng tròn."""
    ring = QRectF(9, 9, 146, 146)
    first, second = stack_lines(ring, 40, 18)
    assert first.bottom() <= second.top()
    assert ring.contains(first) and ring.contains(second)
