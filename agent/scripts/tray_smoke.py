"""P4-T12 / D-014: offscreen smoke test of the PySide6 tray UI (no service, no tray icon needed).

Builds the main window and the lock explanation window with the demo data, visits every tab,
checks the "Xem cả tuần" button exists (D-009), and prints how long Qt took to start.
Run by ``dryrun_tray_install.ps1`` with ``QT_QPA_PLATFORM=offscreen``; exit code 0 = OK.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def main() -> int:
    t0 = time.perf_counter()
    import PySide6
    from PySide6.QtWidgets import QApplication

    from tray_ui.ipc_client import MockServiceClient
    from tray_ui.main_window import MainWindow
    from tray_ui.widgets.lock_screen import LockScreenWindow

    t_import = time.perf_counter() - t0
    app = QApplication.instance() or QApplication(sys.argv)
    client = MockServiceClient()
    window = MainWindow(demo_mode=True)
    lock = LockScreenWindow(demo_mode=True)
    for action in ("warn_10", "lock_quota", "block_app", "block_domain", "reset_day"):
        client.trigger_demo_event(action)
        snap = client.get_snapshot()
        window.update_snapshot(snap)
        lock.update_snapshot(snap)
    for tab in ("home", "stats", "requests", "privacy", "safety"):
        window.select_tab(tab)
        app.processEvents()
    if not hasattr(window.stats_page, "week_view_requested"):
        print("SMOKE FAIL: thieu nut 'Xem ca tuan' (D-009)")
        return 1
    t_total = time.perf_counter() - t0
    print(
        f"SMOKE OK pyside={PySide6.__version__} import_sec={t_import:.2f} total_sec={t_total:.2f}"
    )
    window.close()
    lock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
