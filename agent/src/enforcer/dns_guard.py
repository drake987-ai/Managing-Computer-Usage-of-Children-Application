"""Keep the network adapters pointed at the local DNS proxy (F2-7, M3). [ADMIN]

* ``apply``: back up each adapter's DNS (static list or DHCP) once, then set ``127.0.0.1`` /
  ``::1``; optionally add the firewall rule that blocks outside DNS (53/853) except the
  upstreams the proxy uses.
* ``check`` (called periodically by the service): an adapter whose DNS no longer points at the
  proxy — changed by hand, or a new Wi-Fi/Ethernet adapter — is set back; the list of changed
  adapters is returned so the service can tell the parent and the child (NT1: nothing silent).
* ``restore`` (uninstall, F4-5): put every adapter back exactly as backed up, remove the rule.

The original servers are also the natural upstream for the proxy (the router or ISP resolver),
see :meth:`DnsGuard.original_upstreams`.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from winapi.firewall import Firewall
from winapi.netdns import LOCAL_DNS, AdapterDns, NetDns

BACKUP_NAME = "dns_backup.json"


def points_at_proxy(adapter: AdapterDns, local: Iterable[str] = LOCAL_DNS) -> bool:
    servers = adapter.servers
    return bool(servers) and set(servers) <= set(local)


@dataclass
class GuardReport:
    applied: list[str] = field(default_factory=list)  # adapter aliases now on the proxy
    reset: list[str] = field(default_factory=list)  # aliases found changed and set back
    restored: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class DnsGuard:
    def __init__(
        self,
        netdns: NetDns,
        backup_path: Path,
        firewall: Firewall | None = None,
        local: tuple[str, ...] = LOCAL_DNS,
    ) -> None:
        self.netdns = netdns
        self.backup_path = backup_path
        self.firewall = firewall
        self.local = local

    # --- backup file ------------------------------------------------------------------
    def load_backup(self) -> dict[int, AdapterDns]:
        try:
            data = json.loads(self.backup_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        return {a.index: a for a in (AdapterDns.from_json(d) for d in data.get("adapters", []))}

    def _save_backup(self, backup: dict[int, AdapterDns]) -> None:
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.backup_path.with_suffix(".tmp")
        body = {"adapters": [a.to_json() for a in sorted(backup.values(), key=lambda a: a.index)]}
        tmp.write_text(json.dumps(body, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, self.backup_path)

    def original_upstreams(self) -> list[str]:
        """Servers the adapters used before the agent (proxy upstream candidates), in order."""
        seen: list[str] = []
        for a in self.load_backup().values():
            for s in a.servers:
                if s not in self.local and s not in seen and not s.lower().startswith("fec0:"):
                    seen.append(s)
        return seen

    # --- operations -------------------------------------------------------------------
    def _point_at_proxy(
        self, adapters: list[AdapterDns], report_list: list[str], report: GuardReport
    ) -> None:
        backup = self.load_backup()
        changed = False
        for a in adapters:
            if a.index not in backup and not points_at_proxy(a, self.local):
                backup[a.index] = a  # first sighting: remember the original settings
                changed = True
        if changed:
            self._save_backup(backup)
        for a in adapters:
            if points_at_proxy(a, self.local):
                continue
            try:
                self.netdns.set_servers(a.index, self.local)
                report_list.append(a.alias)
            except Exception as exc:  # noqa: BLE001 — report and keep going with other adapters
                report.errors.append(f"{a.alias}: {exc}")

    def apply(self, upstreams: Iterable[str] = ()) -> GuardReport:
        report = GuardReport()
        self._point_at_proxy(self.netdns.list_adapters(), report.applied, report)
        ups = list(upstreams) or self.original_upstreams()
        if self.firewall is not None and ups:
            try:
                self.firewall.install_dns_block(ups)
            except Exception as exc:  # noqa: BLE001
                report.errors.append(f"firewall: {exc}")
        return report

    def check(self) -> GuardReport:
        report = GuardReport()
        self._point_at_proxy(self.netdns.list_adapters(), report.reset, report)
        return report

    def restore(self) -> GuardReport:
        report = GuardReport()
        backup = self.load_backup()
        for a in self.netdns.list_adapters():
            original = backup.get(a.index)
            try:
                if original is not None and original.static and original.servers:
                    self.netdns.set_servers(a.index, original.servers)
                elif original is not None or points_at_proxy(a, self.local):
                    self.netdns.reset_servers(a.index)
                else:
                    continue
                report.restored.append(a.alias)
            except Exception as exc:  # noqa: BLE001
                report.errors.append(f"{a.alias}: {exc}")
        if self.firewall is not None:
            try:
                self.firewall.remove_dns_block()
            except Exception as exc:  # noqa: BLE001
                report.errors.append(f"firewall: {exc}")
        if not report.errors:
            self.backup_path.unlink(missing_ok=True)
        return report
