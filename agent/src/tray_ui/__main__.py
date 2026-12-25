"""Entrypoint for OpenGuard Kids Tray UI (`python -m tray_ui [--demo]`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running directly as `python -m agent.src.tray_ui` from repo root without PYTHONPATH
_SRC_DIR = str(Path(__file__).resolve().parents[1])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from tray_ui.demo_panel import DemoControlPanel  # noqa: E402
from tray_ui.http_client import HttpServiceClient, ServiceUnavailableError  # noqa: E402
from tray_ui.ipc_client import MockServiceClient  # noqa: E402
from tray_ui.main_window import MainWindow  # noqa: E402
from tray_ui.models import WarningStage  # noqa: E402
from tray_ui.settings import (  # noqa: E402
    TraySettings,
    load_tray_settings,
    play_alert_sound,
    save_tray_settings,
)
from tray_ui.theme import (  # noqa: E402
    build_app_stylesheet,
    build_dark_palette,
    build_light_palette,
)
from tray_ui.tray import TrayController  # noqa: E402
from tray_ui.widgets.lock_screen import LockScreenWindow  # noqa: E402
from tray_ui.widgets.popups import (  # noqa: E402
    BlockExplainDialog,
    ConsentDialog,
    EyeRestDialog,
    GracePeriodDialog,
    UninstallDialog,
)


class TrayAppCoordinator:
    """Coordinates ServiceClient state with MainWindow, Tray, Popups, and LockScreen."""

    def __init__(self, app: QApplication, demo_mode: bool = False) -> None:
        self.app = app
        self.demo_mode = demo_mode
        self.settings = load_tray_settings()
        # --demo: scripted data; otherwise the real service over local IPC (D-004)
        self.client = MockServiceClient() if demo_mode else self._real_client()
        self.tray = TrayController(demo_mode=demo_mode)
        self.window = MainWindow(demo_mode=demo_mode, settings=self.settings)
        self.lock_screen = LockScreenWindow(demo_mode=demo_mode)
        self.demo_panel = DemoControlPanel() if demo_mode else None

        self._grace_shown_for_cycle = False
        self._eye_dialog_open = False
        self._last_block_ts: str | None = None
        self._apply_ui_settings(self.settings)

    @staticmethod
    def _real_client() -> HttpServiceClient:
        from storage.paths import resolve_data_dir

        return HttpServiceClient(resolve_data_dir().path)

    def _heartbeat(self) -> None:
        """F5-9: tell the service the icon is visible (+ idle / foreground app, D-024)."""
        if isinstance(self.client, HttpServiceClient):
            self.client.send_heartbeat()

    def _say(self, exc: Exception) -> None:
        from PySide6.QtWidgets import QMessageBox

        QMessageBox.information(self.window, "OpenGuard Kids", str(exc))

    def start(self) -> int:
        # Mandatory Terms & Privacy consent before monitoring starts (NT1/NT2)
        if not self.demo_mode and not self.settings.terms_accepted:
            dlg = ConsentDialog(
                share_top_apps=self.settings.share_top_apps,
                share_top_domains=self.settings.share_top_domains,
            )
            if dlg.exec() != ConsentDialog.DialogCode.Accepted:
                return 0
            self.settings.terms_accepted = True
            self.settings.share_top_apps = dlg.share_top_apps
            self.settings.share_top_domains = dlg.share_top_domains
            save_tray_settings(self.settings)
            self.window.privacy_page.set_privacy_prefs(
                self.settings.share_top_apps, self.settings.share_top_domains
            )
            self.window.stats_page.set_privacy_prefs(
                self.settings.share_top_apps, self.settings.share_top_domains
            )

        # F5 Chống lạm dụng: if tray icon cannot be shown, agent UI must stop immediately
        if not self.tray.start():
            print(
                "LOI F5: Khong the hien thi bieu tuong khay he thong (System Tray). "
                "Ung dung tu dung de dam bao minh bach (khong chay an).",
                file=sys.stderr,
            )
            return 1

        self.tray.open_tab_requested.connect(self._open_tab)
        self.tray.quit_requested.connect(self.quit_all)
        self.tray.week_view_requested.connect(self._open_week_view)
        self.window.week_view_requested.connect(self._open_week_view)

        self.window.more_time_submitted.connect(self._on_more_time)
        self.window.wrong_block_submitted.connect(self._on_wrong_block)
        self.window.eye_rest_requested.connect(self._show_eye_rest)
        self.window.uninstall_requested.connect(self._show_uninstall)
        self.window.settings_changed.connect(self._on_settings_changed)
        self.window.privacy_prefs_changed.connect(self._on_privacy_prefs_changed)
        self.window.open_terms_requested.connect(self._show_terms_dialog)

        self.lock_screen.ask_more_time.connect(self._on_more_time)
        self.lock_screen.demo_unlock_requested.connect(lambda: self._on_demo_action("reset_day"))

        if self.demo_panel is not None:
            print(
                "[OpenGuard Kids --demo] Mat khau thu nghiem go cai dat: "
                f"{self.client.demo_uninstall_secret}"
            )
            self.demo_panel.trigger_action.connect(self._on_demo_action)
            self.demo_panel.resize_preset.connect(self._resize_main_window)
            self.demo_panel.quit_app.connect(self.quit_all)
            self.demo_panel.show()
            self.demo_panel.move(self.window.x() + self.window.width() + 16, self.window.y())

        self.window.show()
        self.refresh()

        self._timer = QTimer(self.window)
        self._timer.timeout.connect(self.refresh)
        self._timer.start(1000)
        self._heartbeat()
        self._beat_timer = QTimer(self.window)
        self._beat_timer.timeout.connect(self._heartbeat)
        self._beat_timer.start(5000)
        return self.app.exec()

    def refresh(self) -> None:
        try:
            snap = self.client.get_snapshot()
        except ServiceUnavailableError:
            return  # service restarting: keep the last view, retry next second
        if isinstance(self.client, HttpServiceClient):
            for title, text in self.client.take_answers():  # NT3: show the parent's reply
                self.tray.notify(title, text)
        self.tray.update_from_snapshot(snap)
        self.window.update_snapshot(snap)
        self.lock_screen.update_snapshot(snap)

        if snap.is_locked:
            if not self.lock_screen.isVisible():
                self.lock_screen.show()
                self.lock_screen.raise_()
        else:
            if self.lock_screen.isVisible():
                self.lock_screen.hide()

        if snap.warning_stage == WarningStage.GRACE_60S:
            if not self._grace_shown_for_cycle:
                self._grace_shown_for_cycle = True
                dlg = GracePeriodDialog(snap.grace_remaining_sec, self.window)
                dlg.request_more_time.connect(lambda: self._open_tab("requests"))
                dlg.open()
        elif snap.warning_stage != WarningStage.LOCKED:
            self._grace_shown_for_cycle = False

        if snap.latest_block is not None:
            marker = (
                f"{snap.latest_block.event_seq}:"
                f"{snap.latest_block.timestamp}:{snap.latest_block.subject}"
            )
            if marker != self._last_block_ts:
                self._last_block_ts = marker
                dlg = BlockExplainDialog(snap.latest_block, self.window)
                dlg.report_wrong_block.connect(self.window.open_wrong_block_with_subject)
                dlg.request_more_time.connect(lambda: self._open_tab("requests"))
                dlg.finished.connect(self.client.dismiss_block_notice)
                dlg.open()

        if snap.eye_rest_due and not self._eye_dialog_open:
            self._show_eye_rest()

    def _open_week_view(self) -> None:
        """D-009: open the child-view web page (week/month + rule log) with a one-time link."""
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices

        try:
            url = self.client.week_view_url()
        except ServiceUnavailableError as exc:
            self._say(exc)
            return
        if url is None:
            self._say(
                Exception("Chế độ demo chưa nối với máy chủ nên chưa mở được trang xem cả tuần.")
            )
            return
        QDesktopServices.openUrl(QUrl(url))

    def _open_tab(self, tab_key: str) -> None:
        self.window.select_tab(tab_key)
        self.window.showNormal()
        self.window.raise_()
        self.window.activateWindow()

    def _on_more_time(self, reason_code: str) -> None:
        try:
            self.client.submit_more_time(reason_code)
        except ServiceUnavailableError as exc:
            self._say(exc)
        self.refresh()

    def _on_wrong_block(self, subject: str, reason_code: str) -> None:
        try:
            self.client.submit_wrong_block(subject, reason_code)
        except ServiceUnavailableError as exc:
            self._say(exc)
        self.refresh()

    def _show_eye_rest(self) -> None:
        if self._eye_dialog_open:
            return
        self._eye_dialog_open = True
        play_alert_sound(self.settings.sound_enabled, self.settings.sound_kind)
        dlg = EyeRestDialog(self.window)
        handled = [False]

        def _on_snooze(mins: int) -> None:
            handled[0] = True
            self._eye_dialog_open = False
            snoozer = getattr(self.client, "snooze_eye_rest", None)
            if snoozer is not None:
                snoozer(mins)
            else:
                self.client.acknowledge_eye_rest()
            self.refresh()

        def _done() -> None:
            if handled[0]:
                return
            handled[0] = True
            self._eye_dialog_open = False
            self.client.acknowledge_eye_rest()
            self.refresh()

        dlg.snoozed.connect(_on_snooze)
        dlg.finished.connect(lambda _res: _done())
        dlg.open()

    def _show_uninstall(self) -> None:
        dlg = UninstallDialog(self.client.request_uninstall, self.window)
        dlg.exec()

    def _on_settings_changed(self, cfg: TraySettings) -> None:
        cfg.terms_accepted = self.settings.terms_accepted
        cfg.share_top_apps = self.settings.share_top_apps
        cfg.share_top_domains = self.settings.share_top_domains
        self.settings = cfg.normalized()
        save_tray_settings(self.settings)
        self._apply_ui_settings(self.settings)

    def _on_privacy_prefs_changed(self, share_apps: bool, share_domains: bool) -> None:
        self.settings.share_top_apps = share_apps
        self.settings.share_top_domains = share_domains
        save_tray_settings(self.settings)
        self.window.stats_page.set_privacy_prefs(share_apps, share_domains)

    def _show_terms_dialog(self) -> None:
        dlg = ConsentDialog(
            share_top_apps=self.settings.share_top_apps,
            share_top_domains=self.settings.share_top_domains,
            parent=self.window,
        )
        if dlg.exec() == ConsentDialog.DialogCode.Accepted:
            self.settings.terms_accepted = True
            self.settings.share_top_apps = dlg.share_top_apps
            self.settings.share_top_domains = dlg.share_top_domains
            save_tray_settings(self.settings)
            self.window.privacy_page.set_privacy_prefs(
                self.settings.share_top_apps, self.settings.share_top_domains
            )
            self.window.stats_page.set_privacy_prefs(
                self.settings.share_top_apps, self.settings.share_top_domains
            )

    def _resolve_theme(self, mode: str) -> str:
        if mode == "dark":
            return "dark"
        if mode == "system":
            try:
                from PySide6.QtCore import Qt

                hints = self.app.styleHints()
                if hints.colorScheme() == Qt.ColorScheme.Dark:
                    return "dark"
            except Exception:  # noqa: BLE001 — older Qt fallback
                return "light"
        return "light"

    def _apply_ui_settings(self, cfg: TraySettings) -> None:
        resolved = self._resolve_theme(cfg.theme)
        self.app.setPalette(build_dark_palette() if resolved == "dark" else build_light_palette())
        self.app.setStyleSheet(build_app_stylesheet(resolved, cfg.font_size))
        setter = getattr(self.client, "set_eye_rest_minutes", None)
        if setter is not None:
            setter(cfg.eye_rest_min)

    def _on_demo_action(self, action: str) -> None:
        self._last_block_ts = None
        if action == "reset_day":
            self._grace_shown_for_cycle = False
        self.client.trigger_demo_event(action)
        self.refresh()

    def _resize_main_window(self, w: int, h: int) -> None:
        self.window.showNormal()
        self.window.resize(w, h)

    def quit_all(self) -> None:
        self.window.allow_force_close()
        if self.demo_panel is not None:
            self.demo_panel.close()
        self.lock_screen.close()
        self.window.close()
        self.app.quit()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenGuard Kids Tray UI")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Hiển thị bảng điều khiển giả lập để test mọi kịch bản đồ án",
    )
    args = parser.parse_args(argv)

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setPalette(build_light_palette())
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(build_app_stylesheet())

    coordinator = TrayAppCoordinator(app, demo_mode=args.demo)
    return coordinator.start()


if __name__ == "__main__":
    raise SystemExit(main())
