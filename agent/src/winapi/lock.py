"""Lock the child's Windows session with Windows' own lock screen (D-008, F1-1, F1-2, NT6).

* Running **inside** the console session (dev runs, tray): ``user32.LockWorkStation``.
* Running as the service (session 0, LocalSystem): ``LockWorkStation`` only works for the
  calling session, so the service starts ``rundll32.exe user32.dll,LockWorkStation`` in the
  console session with the logged-on user's token (``WTSQueryUserToken`` +
  ``CreateProcessAsUserW``). If that fails, ``WTSDisconnectSession`` sends the console back to
  the Windows sign-in screen — the same native screen, nothing drawn by the agent.

Either way the Windows lock screen keeps its emergency/accessibility features (NT6); the agent
never draws a full-screen overlay (CAM2).
"""

from __future__ import annotations

import ctypes
import logging
import os
from ctypes import wintypes
from typing import Protocol

from winapi.activity import console_session_id, current_session_id

log = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x00000400


class SessionLocker(Protocol):
    def lock(self) -> bool:
        """Lock the interactive session; True when Windows accepted the request."""
        ...


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def lock_current_session() -> bool:
    return bool(ctypes.windll.user32.LockWorkStation())


def _rundll32() -> str:
    root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
    return os.path.join(root, "System32", "rundll32.exe")


def lock_session_as_user(session_id: int) -> bool:
    """From the service: run LockWorkStation inside `session_id` with its user's token."""
    token = wintypes.HANDLE()
    if not ctypes.windll.wtsapi32.WTSQueryUserToken(
        wintypes.ULONG(session_id), ctypes.byref(token)
    ):
        return False
    try:
        si = _StartupInfo()
        si.cb = ctypes.sizeof(_StartupInfo)
        si.lpDesktop = "winsta0\\default"
        pi = _ProcessInformation()
        exe = _rundll32()
        cmd = ctypes.create_unicode_buffer(f'"{exe}" user32.dll,LockWorkStation')
        ok = ctypes.windll.advapi32.CreateProcessAsUserW(
            token,
            exe,
            cmd,
            None,
            None,
            False,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            None,
            None,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            return False
        ctypes.windll.kernel32.CloseHandle(pi.hThread)
        ctypes.windll.kernel32.CloseHandle(pi.hProcess)
        return True
    finally:
        ctypes.windll.kernel32.CloseHandle(token)


def disconnect_session(session_id: int) -> bool:
    """Fallback: send the console back to the Windows sign-in screen."""
    return bool(ctypes.windll.wtsapi32.WTSDisconnectSession(None, session_id, False))


class WindowsLocker:
    """`SessionLocker` for the agent, whichever session it runs in."""

    def lock(self) -> bool:
        if os.name != "nt":
            raise OSError("chỉ chạy trên Windows")
        sid = console_session_id()
        if sid is None:  # nobody at the console: nothing to lock
            return True
        try:
            if current_session_id() == sid:
                return lock_current_session()
        except OSError:
            pass
        if lock_session_as_user(sid):
            return True
        log.warning("không chạy được LockWorkStation trong phiên người dùng; ngắt phiên")
        return disconnect_session(sid)
