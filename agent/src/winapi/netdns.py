"""Read / set the DNS servers of network adapters (F2-7). [ADMIN] for writes.

Uses the built-in ``DnsClient`` PowerShell module (``Get-/Set-DnsClientServerAddress``) through a
fixed argv (no shell, values validated first) so each step is easy to reproduce by hand on the
lab VM. Whether an adapter had *static* DNS or DHCP is read from the TCP/IP registry key
``NameServer`` (empty = DHCP), so ``restore`` can put back exactly what was there.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess  # noqa: S404 — fixed argv, no shell
from dataclasses import dataclass
from typing import Any, Protocol

LOCAL_DNS: tuple[str, ...] = ("127.0.0.1", "::1")


class NetDnsError(RuntimeError):
    """Reading or changing adapter DNS failed (usually: not running as Administrator)."""


@dataclass(frozen=True)
class AdapterDns:
    index: int  # InterfaceIndex
    alias: str  # e.g. "Ethernet", "Wi-Fi" — shown to the parent, not sent anywhere
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]
    static: bool  # False = DNS from DHCP / router advertisement

    @property
    def servers(self) -> tuple[str, ...]:
        return self.ipv4 + self.ipv6

    def to_json(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "alias": self.alias,
            "ipv4": list(self.ipv4),
            "ipv6": list(self.ipv6),
            "static": self.static,
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> AdapterDns:
        return cls(
            index=int(d["index"]),
            alias=str(d["alias"]),
            ipv4=tuple(_ips(d.get("ipv4"))),
            ipv6=tuple(_ips(d.get("ipv6"))),
            static=bool(d.get("static")),
        )


class NetDns(Protocol):
    def list_adapters(self) -> list[AdapterDns]: ...

    def set_servers(self, index: int, servers: tuple[str, ...]) -> None: ...

    def reset_servers(self, index: int) -> None: ...


def _ips(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    # ValueError on anything odd; duplicates dropped (PowerShell may list an address twice).
    return list(dict.fromkeys(str(ipaddress.ip_address(str(v))) for v in values))


# Up adapters (no loopback / tunnels), their DNS servers per family and the static flag.
_LIST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$out = foreach ($a in Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) {
  $v4 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses
  $v6 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6).ServerAddresses
  $k4 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
  $k6 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$($a.InterfaceGuid)"
  $s4 = (Get-ItemProperty -Path $k4 -Name NameServer -ErrorAction SilentlyContinue).NameServer
  $s6 = (Get-ItemProperty -Path $k6 -Name NameServer -ErrorAction SilentlyContinue).NameServer
  [pscustomobject]@{ index = $a.ifIndex; alias = $a.Name; ipv4 = @($v4); ipv6 = @($v6);
                     static = [bool]("$s4$s6".Trim()) }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""


def _powershell(script: str) -> list[str]:
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]


def list_args() -> list[str]:
    return _powershell(_LIST_SCRIPT)


def set_args(index: int, servers: tuple[str, ...]) -> list[str]:
    """argv for ``Set-DnsClientServerAddress`` — values are validated, never interpolated raw."""
    if isinstance(index, bool) or not isinstance(index, int) or index < 1:
        raise ValueError("InterfaceIndex không hợp lệ")
    addrs = _ips(servers)
    if not addrs:
        raise ValueError("cần ít nhất một địa chỉ DNS")
    quoted = ",".join(f"'{a}'" for a in addrs)
    return _powershell(
        f"Set-DnsClientServerAddress -InterfaceIndex {index} -ServerAddresses @({quoted})"
    )


def reset_args(index: int) -> list[str]:
    if isinstance(index, bool) or not isinstance(index, int) or index < 1:
        raise ValueError("InterfaceIndex không hợp lệ")
    return _powershell(f"Set-DnsClientServerAddress -InterfaceIndex {index} -ResetServerAddresses")


def parse_list_output(stdout: str) -> list[AdapterDns]:
    data = json.loads(stdout or "[]")
    if isinstance(data, dict):
        data = [data]
    return [AdapterDns.from_json(d) for d in data]


class WindowsNetDns:
    def _run(self, argv: list[str]) -> str:
        try:
            done = subprocess.run(  # noqa: S603 — fixed argv built above
                argv, capture_output=True, text=True, timeout=30, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise NetDnsError(str(exc)) from exc
        if done.returncode != 0:
            raise NetDnsError((done.stderr or done.stdout).strip()[:300])
        return done.stdout

    def list_adapters(self) -> list[AdapterDns]:
        return parse_list_output(self._run(list_args()))

    def set_servers(self, index: int, servers: tuple[str, ...]) -> None:
        self._run(set_args(index, servers))

    def reset_servers(self, index: int) -> None:
        self._run(reset_args(index))
