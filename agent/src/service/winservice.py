"""Windows service shell (D-1, M5) — ``OpenGuardKids``, LocalSystem, automatic start.

Installed by ``agent/scripts/install_service.ps1`` (which also sets the Recovery Options:
restart after 5 s / 5 s / 30 s with ``sc failure``). The service is **visible** in services.msc
and Task Manager under its real name and description (CAM1–CAM2: nothing hidden); it can be
stopped by an administrator, and is removed with the parent's password (F4-5).

    python -m service.winservice install|start|stop|remove|debug   (pywin32 command line)
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

# pythonservice.exe imports this file by path: make `agent/src` importable for the other packages.
_SRC = str(Path(__file__).resolve().parents[1])
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import servicemanager  # noqa: E402
import win32event  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

SERVICE_NAME = "OpenGuardKids"
DISPLAY_NAME = "OpenGuard Kids Agent"
DESCRIPTION = (
    "Công cụ đồng hành của gia đình: tính giờ dùng máy, lọc web, giải thích mọi lần chặn cho trẻ. "
    "Gỡ bằng mật khẩu phụ huynh (uninstall_service.ps1)."
)

log = logging.getLogger(__name__)


def service_exe(prefix: str = sys.prefix) -> str | None:
    """``<venv>\\Scripts\\pythonservice.exe``, put there by install_service.ps1. pywin32's default
    (the venv root) makes Python look for site-packages one folder too high."""
    exe = Path(prefix) / "Scripts" / "pythonservice.exe"
    return str(exe) if exe.is_file() else None


class OpenGuardKidsService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = DISPLAY_NAME
    _svc_description_ = DESCRIPTION
    _exe_name_ = service_exe()

    def __init__(self, args: list[str]) -> None:
        super().__init__(args)
        self._stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self.host = None

    def SvcStop(self) -> None:  # noqa: N802 — pywin32 API name
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self._stop_handle)

    def SvcDoRun(self) -> None:  # noqa: N802 — pywin32 API name
        from service.host import build_host

        servicemanager.LogInfoMsg(f"{SERVICE_NAME}: đang khởi động")
        try:
            self.host = build_host()
            self.host.start()
        except Exception as exc:  # report and exit non-zero → Recovery Options restart us
            servicemanager.LogErrorMsg(f"{SERVICE_NAME}: lỗi khởi động {type(exc).__name__}")
            raise
        win32event.WaitForSingleObject(self._stop_handle, win32event.INFINITE)
        self.host.stop()
        servicemanager.LogInfoMsg(f"{SERVICE_NAME}: đã dừng")


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv if argv is None else argv
    if len(argv) == 1:  # started by the Service Control Manager
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OpenGuardKidsService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OpenGuardKidsService, argv=argv)


if __name__ == "__main__":
    main()
