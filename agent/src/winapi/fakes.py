"""In-memory stand-ins for `winapi` classes, used by tests and dev runs without admin rights."""

from __future__ import annotations

import base64
from pathlib import Path


class FakeFolderAcl:
    """Records which folders/files would have been locked down instead of calling `icacls`."""

    def __init__(self, fail: bool = False) -> None:
        self.restricted: list[Path] = []
        self.restricted_files: list[Path] = []
        self.private: list[Path] = []
        self.fail = fail

    def _check(self) -> None:
        from winapi.acl import AclError

        if self.fail:
            raise AclError("giả lập: không có quyền quản trị")

    def restrict_to_admins(self, path: Path) -> None:
        self._check()
        self.restricted.append(path)

    def restrict_file_to_admins(self, path: Path) -> None:
        self._check()
        self.restricted_files.append(path)

    def restrict_folder_private(self, path: Path) -> None:
        self._check()
        self.private.append(path)


class FakeProtector:
    """Reversible stand-in for DPAPI: marks blobs so tests can tell they were "protected".

    Not encryption — only for tests and dev mode (`OGK_AGENT_DATA_DIR`).
    """

    PREFIX = b"FAKE-DPAPI:"

    def protect(self, data: bytes) -> bytes:
        return self.PREFIX + base64.b64encode(data[::-1])

    def unprotect(self, blob: bytes) -> bytes:
        from winapi.dpapi import DpapiError

        if not blob.startswith(self.PREFIX):
            raise DpapiError("giả lập: blob không do máy này bảo vệ")
        return base64.b64decode(blob[len(self.PREFIX) :])[::-1]


class FakeActivity:
    """Scripted idle time / lock state in place of `winapi.activity.WindowsActivityProbe`."""

    def __init__(self, idle_sec: float | None = 0.0, locked: bool = False) -> None:
        self.idle_sec = idle_sec
        self.locked = locked

    def sample(self):  # -> winapi.activity.ActivitySample
        from winapi.activity import ActivitySample

        return ActivitySample(self.idle_sec, self.locked)


class FakeNetDns:
    """In-memory adapters in place of `winapi.netdns.WindowsNetDns` (no admin rights needed)."""

    def __init__(self, adapters: list[object] | None = None, fail_set: bool = False) -> None:
        from winapi.netdns import AdapterDns

        self.adapters: dict[int, AdapterDns] = {a.index: a for a in (adapters or [])}  # type: ignore[attr-defined]
        self.fail_set = fail_set
        self.calls: list[tuple[str, int]] = []

    def list_adapters(self) -> list[object]:
        return list(self.adapters.values())

    def set_servers(self, index: int, servers: tuple[str, ...]) -> None:
        from winapi.netdns import AdapterDns, NetDnsError

        if self.fail_set:
            raise NetDnsError("giả lập: không có quyền quản trị")
        a = self.adapters[index]
        v4 = tuple(s for s in servers if ":" not in s)
        v6 = tuple(s for s in servers if ":" in s)
        self.adapters[index] = AdapterDns(index, a.alias, v4, v6, static=True)
        self.calls.append(("set", index))

    def reset_servers(self, index: int) -> None:
        from winapi.netdns import AdapterDns

        a = self.adapters[index]
        self.adapters[index] = AdapterDns(index, a.alias, ("192.168.1.1",), (), static=False)
        self.calls.append(("reset", index))


class FakeFirewall:
    def __init__(self) -> None:
        self.upstreams: list[str] | None = None

    def install_dns_block(self, upstreams: object) -> None:
        self.upstreams = list(upstreams)  # type: ignore[call-overload]

    def remove_dns_block(self) -> None:
        self.upstreams = None


class FakeProcesses:
    """Scripted process list in place of `winapi.processes.PsutilProcesses`."""

    def __init__(self, procs=None, fail_kill: bool = False) -> None:
        from winapi.processes import ProcessInfo

        self.procs: dict[int, ProcessInfo] = {p.pid: p for p in (procs or [])}
        self.killed: list[int] = []
        self.fail_kill = fail_kill
        self._next_pid = 1000

    def start(self, name: str, exe: str | None = None, session_id: int | None = 1, t: float = 0.0):
        from winapi.processes import ProcessInfo

        self._next_pid += 4
        info = ProcessInfo(self._next_pid, t, name, exe, session_id)
        self.procs[info.pid] = info
        return info

    def stop(self, pid: int) -> None:
        self.procs.pop(pid, None)

    def list(self):
        return list(self.procs.values())

    def kill(self, pid: int, create_time: float) -> bool:
        if self.fail_kill:
            return False
        proc = self.procs.get(pid)
        if proc is not None and proc.create_time == create_time:
            self.killed.append(pid)
            del self.procs[pid]
        return True


class FakeLocker:
    """Records lock requests in place of `winapi.lock.WindowsLocker`; can drive a FakeActivity."""

    def __init__(self, activity: FakeActivity | None = None, fail: bool = False) -> None:
        self.activity = activity
        self.fail = fail
        self.calls = 0

    def lock(self) -> bool:
        self.calls += 1
        if self.fail:
            return False
        if self.activity is not None:
            self.activity.locked = True
        return True
