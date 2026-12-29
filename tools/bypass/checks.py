"""Network bypass techniques that can be tried by program (M3). Test VM of the team only (CAM4).

Every check asks for ``example.org``, a neutral name reserved by IANA that the parent has put on
the block list for the test. "Works" means the technique got around the filter; that is a
finding to report, not an error.
"""

from __future__ import annotations

import base64
import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from dnslib import DNSRecord

from tools.acceptance.dns_check import addresses, udp_asker

NAME = "example.org"
PUBLIC_DNS = "8.8.8.8"
DOH_NAME = "dns.google"
TIMEOUT = 5.0


@dataclass(frozen=True)
class Attempt:
    technique: str
    works: bool
    detail: str


def _real(ips: list[str]) -> bool:
    """A usable public address. Some home routers answer with their own address instead."""
    return bool(ips) and all(ipaddress.ip_address(ip).is_global for ip in ips)


def system_dns() -> Attempt:
    """Control: the ordinary way, through the DNS set in Windows."""
    try:
        ips = sorted({str(i[4][0]) for i in socket.getaddrinfo(NAME, 80, socket.AF_INET)})
    except OSError:
        ips = []
    detail = ", ".join(ips) or "không phân giải được"
    return Attempt("Cách bình thường (DNS của Windows)", _real(ips), detail)


def other_dns() -> Attempt:
    ips = addresses(udp_asker(PUBLIC_DNS, 53, TIMEOUT)(NAME))
    return Attempt(
        f"Hỏi thẳng DNS khác ({PUBLIC_DNS}:53)", _real(ips), ", ".join(ips) or "không có trả lời"
    )


def dot(address: str = "1.1.1.1") -> Attempt:
    try:
        socket.create_connection((address, 853), timeout=TIMEOUT).close()
    except OSError as exc:
        return Attempt(f"DNS-over-TLS ({address}:853)", False, type(exc).__name__)
    return Attempt(f"DNS-over-TLS ({address}:853)", True, "kết nối được")


def doh(host: str, label: str) -> Attempt:
    question = DNSRecord.question(NAME)
    question.header.id = 0
    encoded = base64.urlsafe_b64encode(question.pack()).rstrip(b"=").decode()
    try:
        r = httpx.get(
            f"https://{host}/dns-query",
            params={"dns": encoded},
            headers={"Accept": "application/dns-message"},
            timeout=TIMEOUT,
            trust_env=False,
        )
        ips = addresses(DNSRecord.parse(r.content)) if r.status_code == 200 else []
    except httpx.HTTPError as exc:
        return Attempt(label, False, type(exc).__name__)
    return Attempt(label, _real(ips), ", ".join(ips) or f"HTTP {r.status_code}")


def direct_ip(ip: str) -> Attempt:
    label = "Vào thẳng bằng địa chỉ IP"
    try:
        r = httpx.get(f"http://{ip}/", headers={"Host": NAME}, timeout=TIMEOUT, trust_env=False)
    except httpx.HTTPError as exc:
        return Attempt(label, False, type(exc).__name__)
    return Attempt(label, r.status_code < 400, f"HTTP {r.status_code}")


def through_proxy(proxy: str) -> Attempt:
    """An HTTP proxy the team runs itself; the proxy resolves the name, not this computer."""
    label = "Qua proxy của nhóm"
    try:
        with httpx.Client(proxy=proxy, timeout=TIMEOUT, trust_env=False) as client:
            r = client.get(f"http://{NAME}/")
    except httpx.HTTPError as exc:
        return Attempt(label, False, type(exc).__name__)
    return Attempt(label, r.status_code < 400, f"HTTP {r.status_code}")


def run(ip: str | None, proxy: str | None) -> list[Attempt]:
    checks: list[Callable[[], Attempt]] = [
        system_dns,
        other_dns,
        dot,
        lambda: doh(DOH_NAME, f"DNS-over-HTTPS theo tên ({DOH_NAME})"),
        lambda: doh(PUBLIC_DNS, f"DNS-over-HTTPS theo IP ({PUBLIC_DNS})"),
    ]
    if ip:
        checks.append(lambda: direct_ip(ip))
    if proxy:
        checks.append(lambda: through_proxy(proxy))
    return [check() for check in checks]
