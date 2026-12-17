"""Firewall rules against DNS bypass (F2-7, M3 "đổi DNS thủ công", DNS-over-TLS). [ADMIN]

Windows Firewall has no "block everyone except program X" rule: a block rule always beats an
allow rule. So the rule blocks outbound TCP/UDP 53 and 853 to every remote address **except
the agent's configured upstream resolvers** (the complement of their addresses, computed here).
Effect: a browser or app that talks to 8.8.8.8:53 or a DoT server directly is cut off, while the
local proxy still reaches its upstream. Loopback (127.0.0.1 → proxy) is never filtered.

The rules have a plain visible name in "Windows Defender Firewall with Advanced Security"
(nothing hidden, CAM2) and are removed on uninstall.
"""

from __future__ import annotations

import ipaddress
import subprocess  # noqa: S404 — fixed argv, no shell
from collections.abc import Iterable
from typing import Protocol

RULE_NAME = "OpenGuard Kids - block outside DNS"
DNS_PORTS = "53,853"

_V4_ALL = ipaddress.ip_network("0.0.0.0/0")
_V6_ALL = ipaddress.ip_network("::/0")


class FirewallError(RuntimeError):
    pass


class Firewall(Protocol):
    def install_dns_block(self, upstreams: Iterable[str]) -> None: ...

    def remove_dns_block(self) -> None: ...


def complement_ranges(allowed: Iterable[str]) -> list[str]:
    """Every IPv4/IPv6 address except ``allowed``, as ``first-last`` ranges for netsh."""
    v4: list[ipaddress.IPv4Address] = []
    v6: list[ipaddress.IPv6Address] = []
    for a in allowed:
        ip = ipaddress.ip_address(a)
        (v4 if ip.version == 4 else v6).append(ip)  # type: ignore[arg-type]
    out: list[str] = []
    for full, holes in ((_V4_ALL, sorted(set(v4))), (_V6_ALL, sorted(set(v6)))):
        start = int(full.network_address)
        end = int(full.broadcast_address)
        cls = type(full.network_address)
        for hole in holes:
            h = int(hole)
            if h > start:
                out.append(f"{cls(start)}-{cls(h - 1)}")
            start = h + 1
        if start <= end:
            out.append(f"{cls(start)}-{cls(end)}")
    return out


def add_rule_args(protocol: str, upstreams: Iterable[str]) -> list[str]:
    if protocol not in ("UDP", "TCP"):
        raise ValueError("protocol phải là UDP hoặc TCP")
    ups = list(upstreams)
    if not ups:
        raise ValueError("cần ít nhất một upstream để agent còn phân giải được")
    return [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={RULE_NAME}", "dir=out", "action=block", f"protocol={protocol}",
        f"remoteport={DNS_PORTS}", f"remoteip={','.join(complement_ranges(ups))}",
        "enable=yes", "profile=any",
    ]  # fmt: skip


def delete_rule_args() -> list[str]:
    return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_NAME}"]


class WindowsFirewall:
    def _run(self, argv: list[str], ok_codes: tuple[int, ...] = (0,)) -> None:
        try:
            done = subprocess.run(  # noqa: S603 — fixed argv built above
                argv, capture_output=True, text=True, timeout=30, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(str(exc)) from exc
        if done.returncode not in ok_codes:
            raise FirewallError((done.stdout or done.stderr).strip()[:300])

    def install_dns_block(self, upstreams: Iterable[str]) -> None:
        ups = list(upstreams)
        self.remove_dns_block()  # idempotent: never stack duplicate rules
        for proto in ("UDP", "TCP"):
            self._run(add_rule_args(proto, ups))

    def remove_dns_block(self) -> None:
        self._run(delete_rule_args(), ok_codes=(0, 1))  # 1 = no such rule
