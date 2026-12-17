"""Running processes for the app controller (F2-1, F2-2): list them and end one.

Only what is needed to match a rule is read: process id, start time, file name, path of the
executable and the Windows session. No command lines, window titles or user names (NT2).
Session 0 holds services: the controller never touches it.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol

import psutil


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    create_time: float  # with `pid`, identifies the process (pids are reused)
    name: str  # executable file name as Windows reports it
    exe: str | None  # full path of the executable; None when access is denied
    session_id: int | None  # Windows session; None = unknown


class ProcessSource(Protocol):
    def list(self) -> list[ProcessInfo]: ...

    def kill(self, pid: int, create_time: float) -> bool:
        """End the process if it is still the same one; True when it is gone."""
        ...


def _session_id(pid: int) -> int | None:
    if sys.platform != "win32":
        return None
    from ctypes import wintypes

    sid = wintypes.DWORD()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(wintypes.DWORD(pid), ctypes.byref(sid)):
        return None
    return int(sid.value)


class PsutilProcesses:
    """`ProcessSource` backed by psutil (works as SYSTEM from the service, or as a user)."""

    def _iter(self) -> Iterator[ProcessInfo]:
        for proc in psutil.process_iter(["pid", "name", "create_time"]):
            info = proc.info
            name, created = info.get("name"), info.get("create_time")
            if not name or created is None or info["pid"] in (0, 4):  # idle / System
                continue
            try:
                exe = proc.exe() or None
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                exe = None
            yield ProcessInfo(info["pid"], float(created), name, exe, _session_id(info["pid"]))

    def list(self) -> list[ProcessInfo]:
        return list(self._iter())

    def kill(self, pid: int, create_time: float) -> bool:
        try:
            proc = psutil.Process(pid)
            if abs(proc.create_time() - create_time) > 0.01:  # pid reused: not our target
                return True
            proc.kill()
            proc.wait(timeout=3)
            return True
        except psutil.NoSuchProcess:
            return True
        except (psutil.AccessDenied, psutil.TimeoutExpired, OSError):
            return False
