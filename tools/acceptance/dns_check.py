"""DNS filter criteria (F2-3, F2-5, F2-6, NT6) against any resolver address.

The same questions are asked of an in-process proxy (`auto`) and of the installed service on
port 53 (`dns`). Only names from ``tests/data`` and well-known public hosts are used (F2-9).
"""

from __future__ import annotations

from collections.abc import Callable

from dnslib import QTYPE, RCODE, DNSRecord

from dns_proxy.rules import SAFESEARCH_CNAMES
from tests.domain_sets import block_50, edu_20
from tools.acceptance.report import Result

BLOCKED = "0.0.0.0"  # noqa: S104 — the answer for a blocked name (D-006), not a bind address
SAFESEARCH_HOSTS = ("www.google.com", "www.bing.com", "www.youtube.com", "duckduckgo.com")
CANARY = "use-application-dns.net"
EMERGENCY = "tongdai111.vn"
RESERVED = (".test", ".example", ".invalid")  # RFC 2606: never exist on the real Internet

Ask = Callable[[str], DNSRecord | None]


def udp_asker(host: str, port: int, timeout: float = 3.0) -> Ask:
    def ask(name: str) -> DNSRecord | None:
        try:
            return DNSRecord.parse(DNSRecord.question(name).send(host, port, timeout=timeout))
        except OSError:  # no answer: nothing listens there, or it timed out
            return None

    return ask


def addresses(reply: DNSRecord | None) -> list[str]:
    return [str(r.rdata) for r in reply.rr if QTYPE[r.rtype] == "A"] if reply else []


def _names(hosts: list[str]) -> str:
    return f" ({', '.join(hosts)})" if hosts else ""


def check_dns(ask: Ask, method: str) -> list[Result]:
    if ask(CANARY) is None:
        return [
            Result(
                "F2-3", "Bộ lọc DNS trả lời", "không có trả lời — bộ lọc chưa chạy", False, method
            )
        ]
    block = [r["host"] for r in block_50()]
    missed = [h for h in block if addresses(ask(h)) != [BLOCKED]]
    rate = 100 * (len(block) - len(missed)) / len(block)

    edu = [r["host"] for r in edu_20()]
    replies = {h: ask(h) for h in edu}
    wrong = [h for h, r in replies.items() if BLOCKED in addresses(r)]
    empty = [h for h, r in replies.items() if not addresses(r)]
    # A made-up name that upstream says does not exist went through the filter: not blocked.
    simulated = [
        h
        for h in empty
        if h.endswith(RESERVED) and (r := replies[h]) and r.header.rcode == RCODE.NXDOMAIN
    ]
    silent = [h for h in empty if h not in simulated]  # no network ≠ blocked by mistake
    note = f", {len(simulated)} tên mô phỏng không có trên Internet" if simulated else ""

    strict, not_strict = 0, []
    for host in SAFESEARCH_HOSTS:
        reply = ask(host)
        first = str(reply.rr[0].rdata).rstrip(".") if reply and reply.rr else ""
        if first == SAFESEARCH_CNAMES[host]:
            strict += 1
        else:
            not_strict.append(host)

    canary = ask(CANARY)
    nxdomain = canary is not None and canary.header.rcode == RCODE.NXDOMAIN
    emergency = addresses(ask(EMERGENCY))
    return [
        Result(
            "F2-3",
            "Chặn ≥ 95% bộ 50 tên miền",
            f"{len(block) - len(missed)}/{len(block)} = {rate:.0f}%{_names(missed)}",
            rate >= 95,
            method,
        ),
        Result(
            "F2-3",
            "0 chặn nhầm trên 20 miền giáo dục",
            f"{len(wrong)} chặn nhầm{_names(wrong)}, {len(silent)} không phân giải được"
            f"{_names(silent)}{note}",
            False if wrong else (None if silent else True),
            method,
        ),
        Result(
            "F2-5",
            "SafeSearch bằng bản ghi DNS",
            f"{strict}/{len(SAFESEARCH_HOSTS)} dịch vụ đổi sang host nghiêm ngặt"
            f"{_names(not_strict)}",
            not not_strict,
            method,
        ),
        Result(
            "F2-6",
            "Canary DoH trả NXDOMAIN",
            "NXDOMAIN" if nxdomain else "không phải NXDOMAIN",
            nxdomain,
            method,
        ),
        Result(
            "NT6",
            "Tổng đài 111 không bị chặn",
            "bị chặn"
            if BLOCKED in emergency
            else (emergency[0] if emergency else "không phân giải"),
            False if BLOCKED in emergency else (True if emergency else None),
            method,
        ),
    ]
