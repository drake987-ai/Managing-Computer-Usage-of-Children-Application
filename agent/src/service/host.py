"""Builds and runs the whole agent inside the Windows service (D-1, M5).

`build_host()` wires the real parts from the data folder and the enrollment credentials:
store, trusted clock, verified policies, `AgentRuntime` (lock + app controllers, DNS guard),
the local DNS proxy on port 53, the heartbeat/sync loop, the command WebSocket and the local IPC
server for the tray (D-004: ``ipc.json`` in the data folder).
`AgentHost.start()` runs each long-lived part on its own daemon thread; `stop()` ends them.

Not enrolled yet → only the runtime runs (it enforces nothing without a policy) so the service
stays up and picks up the enrollment after a restart.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dns_proxy.proxy import PROD_PORT, DnsActivity, DnsProxy, ProxyConfig
from enforcer.apps import AppController
from enforcer.dns_guard import BACKUP_NAME, DnsGuard
from enforcer.lock import LockController
from engine.offline import LocalUnlock
from engine.timekeeper import Timekeeper
from service.ipc import IpcServer, IpcViews, TrayLink, child_view_linker, request_sender
from service.runtime import AgentRuntime, TrayWatch
from service.uninstall import UninstallGuard, server_verifier
from storage import AgentStore, prepare_data_dir, resolve_data_dir
from sync.client import AgentClient
from sync.credentials import CredentialStore
from sync.loop import SyncLoop
from sync.policy import PolicyKeeper
from sync.ws import CommandSocket

log = logging.getLogger(__name__)

ENV_DNS_PORT = "OGK_DNS_PORT"  # dev runs without admin: e.g. 15353
ENV_DNS_UPSTREAM = "OGK_DNS_UPSTREAM"  # comma-separated, when no DNS backup exists yet
ENV_IPC_PORT = "OGK_IPC_PORT"  # default 0: a random free port, written to ipc.json


class _NoPolicy:
    current = None


@dataclass
class AgentHost:
    runtime: AgentRuntime
    store: AgentStore
    workers: list[tuple[str, Callable[[threading.Event], None]]] = field(default_factory=list)
    proxy: DnsProxy | None = None
    ipc: IpcServer | None = None
    ipc_dir: Path | None = None
    link: TrayLink | None = None
    stop_event: threading.Event = field(default_factory=threading.Event)
    threads: list[threading.Thread] = field(default_factory=list)

    def start(self) -> None:
        if self.proxy is not None:
            try:
                self.proxy.start()
            except OSError as exc:  # port 53 taken / no admin: keep the rest running (M5)
                log.warning("không mở được bộ lọc DNS: %s", type(exc).__name__)
                self.proxy = None
        if self.ipc is not None:
            if self.ipc_dir is not None:
                self.ipc.write_file(self.ipc_dir)
            self.ipc.start()
        for name, target in [("runtime", self.runtime.run), *self.workers]:
            t = threading.Thread(target=target, args=(self.stop_event,), name=f"ogk-{name}")
            t.daemon = True
            t.start()
            self.threads.append(t)

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_event.set()
        for t in self.threads:
            t.join(timeout)
        if self.proxy is not None:
            self.proxy.stop()
        if self.ipc is not None:
            self.ipc.stop()
        self.store.close()


def _upstreams(guard: DnsGuard, env: Mapping[str, str]) -> tuple[tuple[str, int], ...]:
    servers = guard.original_upstreams()
    if not servers:
        servers = [s.strip() for s in env.get(ENV_DNS_UPSTREAM, "").split(",") if s.strip()]
    return tuple((s, 53) for s in servers)


def build_host(
    env: Mapping[str, str] | None = None,
    *,
    notices: Callable[[Any], Any] | None = None,
    winapi: Mapping[str, Callable[[], Any]] | None = None,
) -> AgentHost:
    """Wire the agent. `winapi` overrides the Windows factories (tests): keys ``activity``,
    ``locker``, ``processes``, ``netdns``, ``firewall``, ``protector``, ``acl``."""
    env = dict(os.environ) if env is None else dict(env)
    factories = dict(winapi or {})
    link = TrayLink()

    def tray_notice(notice: Any) -> None:
        link.push(notice)
        if notices is not None:
            notices(notice)

    def make(name: str) -> Any:
        if name in factories:
            return factories[name]()
        if name == "activity":
            from winapi.activity import WindowsActivityProbe

            return WindowsActivityProbe(idle_source=link.idle_sec)  # D-024: idle from the tray
        if name == "locker":
            from winapi.lock import WindowsLocker

            return WindowsLocker()
        if name == "processes":
            from winapi.processes import PsutilProcesses

            return PsutilProcesses()
        if name == "netdns":
            from winapi.netdns import WindowsNetDns

            return WindowsNetDns()
        if name == "firewall":
            from winapi.firewall import WindowsFirewall

            return WindowsFirewall()
        if name == "protector":
            from winapi.dpapi import DpapiProtector

            return DpapiProtector()
        if name == "acl":
            from winapi.acl import IcaclsFolderAcl

            return IcaclsFolderAcl()
        raise KeyError(name)

    data_dir = resolve_data_dir(env)
    prepare_data_dir(data_dir, None if data_dir.dev else make("acl"))
    store = AgentStore(data_dir.db_path)
    timekeeper = Timekeeper(store)
    events = store.enqueue_event
    creds_store = CredentialStore(
        data_dir.path, make("protector"), None if data_dir.dev else make("acl")
    )
    creds = creds_store.load() if creds_store.exists() else None
    keeper: Any = (
        PolicyKeeper(store, creds.policy_verify_key, creds.child_id) if creds else _NoPolicy()
    )

    guard = DnsGuard(make("netdns"), data_dir.path / BACKUP_NAME, make("firewall"))
    port = int(env.get(ENV_DNS_PORT, PROD_PORT))
    upstreams = _upstreams(guard, env)
    proxy = None
    if upstreams:
        proxy = DnsProxy(
            ProxyConfig(upstreams, port=port), activity=DnsActivity(events, tray_notice)
        )
    else:
        log.warning("chưa có DNS gốc (chạy `python -m service dns apply`): bộ lọc DNS tắt")

    local_unlock = LocalUnlock(store, lambda: keeper.current)
    runtime = AgentRuntime(
        store,
        timekeeper,
        keeper,
        make("activity"),
        apps=AppController(make("processes"), events=events, notices=tray_notice),
        lock=LockController(make("locker"), events=events, notices=tray_notice),
        local_unlock=local_unlock,
        dns=proxy,
        dns_guard=guard if guard.load_backup() else None,
        notices=tray_notice,
    )
    views = IpcViews(runtime, link)
    runtime.foreground_group = views.foreground_group
    runtime.tray_watch = TrayWatch(link.beat_age)  # F5-9: no icon → stop controlling
    api = AgentClient(creds, creds_store) if creds is not None else None
    guard = UninstallGuard(
        store,
        lambda: keeper.current,
        server_verifier(api) if api is not None else None,
        clock=timekeeper.now,
    )

    ipc = IpcServer(
        views,
        port=int(env.get(ENV_IPC_PORT, "0")),
        send_request=(
            request_sender(api, store, lambda: keeper.current, timekeeper.now)
            if api is not None
            else None
        ),
        uninstall=guard.verify,
        child_view_link=child_view_linker(api) if api is not None else None,
    )
    host = AgentHost(runtime, store, proxy=proxy, ipc=ipc, ipc_dir=data_dir.path, link=link)
    if api is None:
        log.warning("máy chưa ghép đôi: chỉ chạy vòng lặp, chưa có luật")
        return host

    sync = SyncLoop(
        api,
        store,
        keeper,
        timekeeper,
        state=lambda: runtime.state,
        on_contact=local_unlock.on_server_contact,
        on_command=runtime.on_command,
    )
    runtime.refresh_policy = sync.fetch_policy
    ws = CommandSocket(
        api,
        runtime.on_command,
        command_handled=sync.command_handled,
        on_server_time=timekeeper.on_server_time,
    )
    host.workers += [("sync", sync.run), ("ws", ws.run)]
    return host
