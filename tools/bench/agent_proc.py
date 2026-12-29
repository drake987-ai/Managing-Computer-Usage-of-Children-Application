"""The real agent service in its own process, with nothing that can touch this computer.

Everything runs as installed (engine, app scan with SHA-256, DNS proxy, sync, WebSocket, IPC)
except: the lock screen, the DNS settings, the firewall and closing programs are stand-ins.
Prints ``READY <pid> <dns port>`` and stops when its standard input closes.
"""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import tools.bench  # noqa: F401 — sets the import path
from service.host import ENV_DNS_PORT, ENV_DNS_UPSTREAM, AgentHost, build_host
from storage.paths import ENV_DATA_DIR
from winapi.fakes import (
    FakeActivity,
    FakeFirewall,
    FakeFolderAcl,
    FakeLocker,
    FakeNetDns,
    FakeProtector,
)
from winapi.processes import PsutilProcesses


class ReadOnlyProcesses(PsutilProcesses):
    """Lists the real processes (that is the cost to measure) but never closes one."""

    def kill(self, pid: int, create_time: float) -> bool:
        return False


def build(data_dir: Path, upstream_port: int) -> AgentHost:
    env = {ENV_DATA_DIR: str(data_dir), ENV_DNS_PORT: "0", ENV_DNS_UPSTREAM: "127.0.0.1"}
    host = build_host(
        env,
        winapi={
            "activity": FakeActivity,
            "locker": FakeLocker,
            "processes": ReadOnlyProcesses,
            "netdns": FakeNetDns,
            "firewall": FakeFirewall,
            "protector": FakeProtector,
            "acl": FakeFolderAcl,
        },
    )
    assert host.proxy is not None
    config = replace(host.proxy.config, upstreams=(("127.0.0.1", upstream_port),))
    host.proxy.config = host.proxy.resolver.config = config
    return host


def main() -> int:
    import os

    host = build(Path(sys.argv[1]), int(sys.argv[2]))
    host.start()
    if host.proxy is None:
        return 1
    print("READY", os.getpid(), host.proxy.ports[0], flush=True)
    sys.stdin.read()  # until the benchmark ends (or dies)
    host.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
