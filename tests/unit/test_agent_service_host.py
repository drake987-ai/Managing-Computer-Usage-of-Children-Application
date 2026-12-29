"""D-1/M5/F4-5: lắp ráp service, lệnh `run`/`uninstall`, vỏ Windows Service và script cài/gỡ."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from service.__main__ import build_parser, cmd_uninstall
from service.host import ENV_DNS_PORT, ENV_DNS_UPSTREAM, build_host
from storage.paths import ENV_DATA_DIR
from winapi.fakes import (
    FakeActivity,
    FakeFirewall,
    FakeFolderAcl,
    FakeLocker,
    FakeNetDns,
    FakeProcesses,
    FakeProtector,
)

SCRIPTS = Path(__file__).resolve().parents[2] / "agent" / "scripts"


def _fakes() -> dict:
    return {
        "activity": FakeActivity,
        "locker": FakeLocker,
        "processes": FakeProcesses,
        "netdns": FakeNetDns,
        "firewall": FakeFirewall,
        "protector": FakeProtector,
        "acl": FakeFolderAcl,
    }


def test_host_runs_and_stops_when_not_enrolled(tmp_path: Path) -> None:
    """M5/P-1: chưa ghép đôi → service vẫn chạy (không có luật thì không chặn gì), dừng gọn."""
    env = {ENV_DATA_DIR: str(tmp_path), ENV_DNS_PORT: "0", ENV_DNS_UPSTREAM: "192.0.2.53"}
    host = build_host(env, winapi=_fakes())
    assert host.workers == []  # no sync / ws without credentials
    host.start()
    try:
        assert host.proxy is not None and host.proxy.ports[0] > 0
        time.sleep(0.3)
        assert all(t.is_alive() for t in host.threads)
        assert host.runtime.decision is None
    finally:
        host.stop()
    assert not any(t.is_alive() for t in host.threads)


def test_host_without_upstream_keeps_running_without_dns_filter(tmp_path: Path) -> None:
    """M5: chưa có DNS gốc (chưa `dns apply`) → tắt bộ lọc DNS nhưng các phần khác vẫn chạy."""
    host = build_host({ENV_DATA_DIR: str(tmp_path)}, winapi=_fakes())
    assert host.proxy is None and host.runtime.dns is None
    host.start()
    host.stop()


def test_uninstall_not_enrolled_needs_no_password(tmp_path: Path) -> None:
    """F4-5: máy chưa ghép đôi → không có mật khẩu nào để kiểm."""

    def never(_prompt: str) -> str:
        raise AssertionError("không được hỏi mật khẩu")

    env = {ENV_DATA_DIR: str(tmp_path)}
    assert cmd_uninstall(env=env, read_password=never, protector=FakeProtector()) == 0


def test_cli_has_run_and_uninstall() -> None:
    """D-1: CLI có lệnh chạy tay và lệnh gỡ."""
    parser = build_parser()
    assert parser.parse_args(["run"]).command == "run"
    assert parser.parse_args(["uninstall"]).command == "uninstall"


def test_install_script_sets_recovery_and_visible_service() -> None:
    """M5/D-1: Recovery Options `sc failure` (restart), tự khởi động, LocalSystem, có mô tả thật."""
    text = (SCRIPTS / "install_service.ps1").read_text(encoding="utf-8-sig")
    assert "sc.exe failure $ServiceName reset= 86400 actions= restart/5000" in text
    assert "--startup auto install" in text
    assert "dns apply" in text and "browser_policies.reg" in text
    assert "IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)" in text


def test_install_script_puts_the_dlls_next_to_the_service_host() -> None:
    """D-1/M5: service chạy từ venv bằng LocalSystem → pythonservice.exe và DLL nằm trong
    venv\\Scripts (ở gốc venv nó không tìm thấy thư viện); Python cài riêng cho một người dùng
    bị từ chối với lời giải thích."""
    text = (SCRIPTS / "install_service.ps1").read_text(encoding="utf-8-sig")
    assert "python3*.dll" in text and "pywin32_system32" in text
    assert text.index("Copy-Item -Destination $SvcDir") < text.index("--startup auto install")
    assert "$SvcDir = Join-Path $Venv 'Scripts'" in text
    assert "WindowsApps|Users" in text and "Install for all users" in text


def test_tray_starts_at_logon_and_is_removed_on_uninstall() -> None:
    """NT1/F5-9: cài → icon khay tự chạy khi đăng nhập (HKLM Run); gỡ → xóa mục Run."""
    install = (SCRIPTS / "install_service.ps1").read_text(encoding="utf-8-sig")
    uninstall = (SCRIPTS / "uninstall_service.ps1").read_text(encoding="utf-8-sig")
    assert "CurrentVersion\\Run" in install and "OpenGuardKidsTray" in install
    assert "tray_ui\\__main__.py" in install
    assert "Remove-ItemProperty" in uninstall and "OpenGuardKidsTray" in uninstall


def test_uninstall_script_checks_password_before_touching_anything() -> None:
    """F4-5/D-015: kiểm mật khẩu trước; sai → thoát; đúng → dừng service rồi mới trả DNS."""
    text = (SCRIPTS / "uninstall_service.ps1").read_text(encoding="utf-8-sig")
    verify = text.index("-m service uninstall")
    stop = text.index("Stop-Service")
    restore = text.index("-m service dns restore")
    remove = text.index("remove")
    assert verify < text.index("exit $LASTEXITCODE") < stop < restore < remove


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_windows_service_class_is_named_and_described() -> None:
    """CAM1–CAM2/D-1: service có tên + mô tả thật (không ẩn, không giả danh)."""
    from service import winservice

    cls = winservice.OpenGuardKidsService
    assert cls._svc_name_ == "OpenGuardKids"
    assert "OpenGuard Kids" in cls._svc_display_name_
    assert "phụ huynh" in cls._svc_description_


@pytest.mark.skipif(sys.platform != "win32", reason="pywin32")
def test_service_host_exe_is_taken_from_scripts(tmp_path: Path) -> None:
    """D-1/M5: service đăng ký với venv\\Scripts\\pythonservice.exe khi tệp đó có."""
    pytest.importorskip("win32serviceutil")
    from service.winservice import service_exe

    assert service_exe(str(tmp_path)) is None
    exe = tmp_path / "Scripts" / "pythonservice.exe"
    exe.parent.mkdir()
    exe.touch()
    assert service_exe(str(tmp_path)) == str(exe)
