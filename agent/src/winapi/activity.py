"""Is someone actually using the computer? Idle time and session lock state (F1-3).

* **Lock state** — `WTSQuerySessionInformationW(WTSSessionInfoEx)` on the active console session.
  Works from the service (session 0). No user logged on / session disconnected counts as locked.
* **Idle time** — `GetLastInputInfo` only sees input of the *calling* session, so it is read
  directly when this process runs in the console session (tray, dev runs). The service (session
  0) gets it from an `idle_source` callable (the tray's report over IPC). Without one, idle time
  is unknown (`None`) and the caller treats the time as used (never under-counts).
  The WTS `LastInputTime` field is **not** used: on a Windows 11 console session it was measured
  at ~10 h stale while the user was active, which would have stopped all counting.

Only the two numbers are read — no window titles, no keystrokes, no user names are kept (NT2).
`foreground_app_name()` (called by the tray, F1-6) returns only the **file name** of the process
that owns the foreground window — never its title.
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass

WTS_SESSION_INFO_EX = 25  # WTS_INFO_CLASS.WTSSessionInfoEx
WTS_ACTIVE = 0  # WTS_CONNECTSTATE_CLASS.WTSActive
WTS_SESSIONSTATE_LOCK = 0  # Windows 10/11 (the meaning was inverted on Windows 7)
WTS_SESSIONSTATE_UNLOCK = 1
NO_SESSION = 0xFFFFFFFF


@dataclass(frozen=True)
class ActivitySample:
    idle_sec: float | None  # seconds since the last keyboard/mouse input; None = unknown
    locked: bool  # session locked, disconnected or nobody logged on


class _Level1(ctypes.Structure):
    _fields_ = [
        ("SessionId", wintypes.ULONG),
        ("SessionState", ctypes.c_int),
        ("SessionFlags", wintypes.LONG),
        ("WinStationName", wintypes.WCHAR * 33),
        ("UserName", wintypes.WCHAR * 21),
        ("DomainName", wintypes.WCHAR * 18),
        ("LogonTime", ctypes.c_longlong),
        ("ConnectTime", ctypes.c_longlong),
        ("DisconnectTime", ctypes.c_longlong),
        ("LastInputTime", ctypes.c_longlong),
        ("CurrentTime", ctypes.c_longlong),
        ("IncomingBytes", wintypes.DWORD),
        ("OutgoingBytes", wintypes.DWORD),
        ("IncomingFrames", wintypes.DWORD),
        ("OutgoingFrames", wintypes.DWORD),
        ("IncomingCompressedBytes", wintypes.DWORD),
        ("OutgoingCompressedBytes", wintypes.DWORD),
    ]


class _InfoEx(ctypes.Structure):
    _fields_ = [("Level", wintypes.DWORD), ("Level1", _Level1)]


class _LastInputInfo(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


@dataclass(frozen=True)
class SessionInfo:
    session_id: int
    connected: bool  # WTSActive
    locked: bool


def _require_windows() -> None:
    if os.name != "nt":
        raise OSError("chỉ chạy trên Windows")


def console_session_id() -> int | None:
    _require_windows()
    sid = ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()
    return None if sid == NO_SESSION else int(sid)


def current_session_id() -> int:
    _require_windows()
    sid = wintypes.DWORD()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        raise ctypes.WinError()
    return int(sid.value)


def session_info(session_id: int) -> SessionInfo:
    _require_windows()
    wts = ctypes.windll.wtsapi32
    buf = ctypes.c_void_p()
    size = wintypes.DWORD()
    ok = wts.WTSQuerySessionInformationW(
        None, wintypes.DWORD(session_id), WTS_SESSION_INFO_EX, ctypes.byref(buf), ctypes.byref(size)
    )
    if not ok:
        raise ctypes.WinError()
    try:
        info = ctypes.cast(buf, ctypes.POINTER(_InfoEx)).contents
        level1 = info.Level1
        connected = level1.SessionState == WTS_ACTIVE
        locked = (not connected) or level1.SessionFlags != WTS_SESSIONSTATE_UNLOCK
        return SessionInfo(int(level1.SessionId), connected, locked)
    finally:
        wts.WTSFreeMemory(buf)


def last_input_idle_sec() -> float:
    """Idle seconds of the **calling** session (GetLastInputInfo)."""
    _require_windows()
    lii = _LastInputInfo(ctypes.sizeof(_LastInputInfo), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
        raise ctypes.WinError()
    now = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
    return ((now - lii.dwTime) & 0xFFFFFFFF) / 1000.0  # 32-bit tick counter wraps every 49 days


def foreground_app_name() -> str | None:
    """File name (e.g. ``game.exe``) of the foreground window's process; None if unknown."""
    _require_windows()
    hwnd = ctypes.windll.user32.GetForegroundWindow()
    if not hwnd:
        return None
    pid = wintypes.DWORD(0)
    ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if not pid.value:
        return None
    import psutil

    try:
        return psutil.Process(pid.value).name().lower() or None
    except (psutil.Error, OSError):
        return None


class WindowsActivityProbe:
    """`sample()` once per service tick.

    `idle_source` returns the console session's idle seconds (or None) when this process is not
    in that session — e.g. the latest value the tray reported over IPC.
    """

    def __init__(self, idle_source: Callable[[], float | None] | None = None) -> None:
        self.idle_source = idle_source

    def sample(self) -> ActivitySample:
        sid = console_session_id()
        if sid is None:
            return ActivitySample(None, True)
        try:
            locked = session_info(sid).locked
        except OSError:
            locked = False  # unknown → count as used
        if locked:
            return ActivitySample(None, True)
        try:
            if current_session_id() == sid:
                return ActivitySample(last_input_idle_sec(), False)
        except OSError:
            return ActivitySample(None, False)
        return ActivitySample(self.idle_source() if self.idle_source else None, False)
