"""F2-3/D-006/NT2: DNS proxy thật trên cổng cao (UDP + TCP) với upstream giả, không ra Internet."""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSLogger, DNSServer

from dns_proxy.proxy import BLOCK_TTL, BLOCKED_V4, BlockNotice, DnsActivity, DnsProxy, ProxyConfig
from dns_proxy.rules import DomainRules
from storage.store import EVENT_FIELDS
from tests.domain_sets import BLOCK_TEST_CATEGORIES, BLOCK_TEST_DOMAINS, block_50, edu_20

UPSTREAM_IP = "203.0.113.7"  # TEST-NET-3 (RFC 5737): never a real site
SET_BY = "Bố Minh"


class FakeUpstream(BaseResolver):
    def __init__(self) -> None:
        self.queries: list[str] = []
        self.lock = threading.Lock()

    def resolve(self, request: DNSRecord, handler: Any) -> DNSRecord:
        with self.lock:
            self.queries.append(str(request.q.qname))
        reply = request.reply()
        if request.q.qtype == QTYPE.A:
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(UPSTREAM_IP), ttl=120))
        return reply


def _bind_same_port(fake: FakeUpstream, logger: DNSLogger) -> tuple[DNSServer, DNSServer, int]:
    """UDP + TCP on one port number. A free UDP port may be taken for TCP by another program
    (WinError 10013/10048), so try another one instead of failing the test at random."""
    for attempt in range(20):
        udp = DNSServer(fake, address="127.0.0.1", port=0, logger=logger)
        port = udp.server.server_address[1]
        try:
            return (
                udp,
                DNSServer(fake, address="127.0.0.1", port=port, tcp=True, logger=logger),
                port,
            )
        except OSError:
            udp.server.server_close()
            if attempt == 19:
                raise
    raise AssertionError("unreachable")


@pytest.fixture
def upstream() -> Iterator[tuple[FakeUpstream, int]]:
    fake = FakeUpstream()
    quiet = DNSLogger(
        log="-request,-reply,-recv,-send,-truncated,-error,-data", logf=lambda _: None
    )
    udp, tcp, port = _bind_same_port(fake, quiet)
    for s in (udp, tcp):
        s.start_thread()
    yield fake, port
    for s in (udp, tcp):
        s.stop()
        s.server.server_close()


@pytest.fixture
def sinks() -> tuple[list[dict[str, Any]], list[BlockNotice]]:
    return [], []


@pytest.fixture
def proxy(
    upstream: tuple[FakeUpstream, int], sinks: tuple[list[dict[str, Any]], list[BlockNotice]]
) -> Iterator[DnsProxy]:
    events, notices = sinks
    rules = DomainRules.from_policy(
        {"domains": {"block": list(BLOCK_TEST_DOMAINS)},
         "categories_blocked": list(BLOCK_TEST_CATEGORIES), "safesearch": True, "doh_block": True},
        SET_BY,
    )  # fmt: skip
    cfg = ProxyConfig(upstreams=(("127.0.0.1", upstream[1]),), port=0, timeout=1.0)
    p = DnsProxy(cfg, rules, DnsActivity(events.append, notices.append), policy_id=7)
    p.start()
    yield p
    p.stop()


def _ask(p: DnsProxy, name: str, qtype: str = "A", tcp: bool = False) -> DNSRecord:
    udp_port, tcp_port = p.ports
    q = DNSRecord.question(name, qtype)
    return DNSRecord.parse(q.send("127.0.0.1", tcp_port if tcp else udp_port, tcp=tcp, timeout=3))


def _ips(reply: DNSRecord) -> list[str]:
    return [str(rr.rdata) for rr in reply.rr]


def test_block_50_and_edu_20_over_real_udp(proxy: DnsProxy) -> None:
    """F2-3/F2-6: chặn ≥95% bộ 50 (gồm DoH) và 0/20 dương tính giả trên miền giáo dục."""
    rows = block_50()
    blocked = sum(_ips(_ask(proxy, r["host"])) == [BLOCKED_V4] for r in rows)
    assert blocked / len(rows) >= 0.95
    false_pos = [r["host"] for r in edu_20() if _ips(_ask(proxy, r["host"])) != [UPSTREAM_IP]]
    assert false_pos == []


def test_blocked_answer_is_null_address_with_short_ttl(proxy: DnsProxy) -> None:
    """F2-3, D-006: chặn → A 0.0.0.0 / AAAA ::, TTL ngắn; loại khác trả NOERROR rỗng."""
    a = _ask(proxy, "www.tiktok.com")
    assert _ips(a) == [BLOCKED_V4] and a.rr[0].ttl == BLOCK_TTL
    assert a.header.rcode == RCODE.NOERROR
    assert _ips(_ask(proxy, "www.tiktok.com", "AAAA")) == ["::"]
    mx = _ask(proxy, "tiktok.com", "MX")
    assert mx.header.rcode == RCODE.NOERROR and mx.rr == []


def test_tcp_works_too(proxy: DnsProxy, upstream: tuple[FakeUpstream, int]) -> None:
    """F2-3: proxy nghe cả TCP; forward qua TCP tới upstream."""
    assert _ips(_ask(proxy, "www.roblox.com", tcp=True)) == [BLOCKED_V4]
    assert _ips(_ask(proxy, "olm.vn", tcp=True)) == [UPSTREAM_IP]


def test_emergency_name_always_resolves(proxy: DnsProxy) -> None:
    """NT6: miền khẩn cấp luôn phân giải dù luật chặn cả nhóm."""
    proxy.update_rules(
        DomainRules.from_policy({"domains": {"block": ["tongdai111.vn"]}}, SET_BY), 8
    )
    assert _ips(_ask(proxy, "www.tongdai111.vn")) == [UPSTREAM_IP]


def test_cache_answers_repeat_queries(proxy: DnsProxy, upstream: tuple[FakeUpstream, int]) -> None:
    """F2-3: cache ngắn — truy vấn lặp không gửi lại upstream; id phản hồi khớp yêu cầu."""
    fake, _ = upstream
    for _ in range(3):
        reply = _ask(proxy, "www.khanacademy.org")
        assert _ips(reply) == [UPSTREAM_IP]
    assert fake.queries.count("www.khanacademy.org.") == 1


def test_upstream_down_gives_servfail(sinks: tuple[list[Any], list[Any]]) -> None:
    """F2-3: upstream không trả lời → SERVFAIL sau timeout, không treo."""
    cfg = ProxyConfig(upstreams=(("127.0.0.1", 9),), port=0, timeout=0.3)
    p = DnsProxy(cfg)
    p.start()
    try:
        assert _ask(p, "hoc.test").header.rcode == RCODE.SERVFAIL
    finally:
        p.stop()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _has_ipv6_loopback() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _has_ipv6_loopback(), reason="máy không có IPv6")
@pytest.mark.parametrize("tcp", [False, True])
def test_blocked_name_is_answered_on_ipv6_loopback(tcp: bool) -> None:
    """F2-7: card mạng trỏ DNS về cả 127.0.0.1 và ::1 nên proxy phải trả lời ở cả hai."""
    rules = DomainRules.from_policy({"domains": {"block": ["chan.test"]}}, SET_BY)
    p = DnsProxy(ProxyConfig(upstreams=(("127.0.0.1", 9),), port=_free_port()), rules)
    p.start()
    try:
        q = DNSRecord.question("www.chan.test")
        raw = q.send("::1", p.config.port, tcp=tcp, timeout=3, ipv6=True)
        assert _ips(DNSRecord.parse(raw)) == [BLOCKED_V4]
    finally:
        p.stop()


def test_no_ipv6_keeps_ipv4_filter_running(monkeypatch: pytest.MonkeyPatch) -> None:
    """M5: máy tắt IPv6 → bộ lọc vẫn chạy ở 127.0.0.1."""
    real = DnsProxy._listen

    def no_v6(self: DnsProxy, host: str) -> None:
        if host == "::1":
            raise OSError("IPv6 tắt")
        real(self, host)

    monkeypatch.setattr(DnsProxy, "_listen", no_v6)
    rules = DomainRules.from_policy({"domains": {"block": ["chan.test"]}}, SET_BY)
    p = DnsProxy(ProxyConfig(upstreams=(("127.0.0.1", 9),), port=_free_port()), rules)
    p.start()
    try:
        assert _ips(_ask(p, "www.chan.test")) == [BLOCKED_V4]
    finally:
        p.stop()


def test_rule_update_applies_without_restart(proxy: DnsProxy) -> None:
    """F2-3: policy mới áp dụng ngay cho truy vấn kế tiếp."""
    assert _ips(_ask(proxy, "www.webtoons.com")) == [UPSTREAM_IP]
    proxy.update_rules(DomainRules.from_policy({"domains": {"block": ["webtoons.com"]}}, SET_BY), 9)
    assert _ips(_ask(proxy, "m.webtoons.com")) == [BLOCKED_V4]


def test_events_and_notices(
    proxy: DnsProxy, sinks: tuple[list[dict[str, Any]], list[BlockNotice]]
) -> None:
    """F3-1/NT2/NT4/D-006: event chỉ có tên miền cấp hai; thông báo chặn có lý do + người đặt,
    gộp tối đa 1 lần/miền/60s; domain_query khử trùng."""
    events, notices = sinks
    for host in ("www.facebook.com", "m.facebook.com", "www.facebook.com"):
        _ask(proxy, host)
    for host in ("vi.wikipedia.org", "en.wikipedia.org"):
        _ask(proxy, host)
    blocked = [e for e in events if e["type"] == "blocked_domain"]
    queries = [e for e in events if e["type"] == "domain_query"]
    assert [e["subject"] for e in blocked] == ["facebook.com"]
    assert [e["subject"] for e in queries] == ["wikipedia.org"]
    assert all(set(e) == EVENT_FIELDS and e["policy_id"] == 7 for e in events)
    assert len(notices) == 1
    n = notices[0]
    assert n.domain == "facebook.com" and n.set_by == SET_BY and SET_BY in n.message


def test_config_refuses_loop_to_itself() -> None:
    """F2-3: proxy từ chối upstream trỏ về chính nó hoặc không có upstream."""
    with pytest.raises(ValueError):
        ProxyConfig(upstreams=(("127.0.0.1", 53),), port=53)
    with pytest.raises(ValueError):
        ProxyConfig(upstreams=())


@pytest.mark.parametrize("tcp", [False, True])
def test_safesearch_answers_cname_then_strict_address(
    proxy: DnsProxy, upstream: tuple[FakeUpstream, int], tcp: bool
) -> None:
    """F2-5: www.google.com → CNAME forcesafesearch.google.com + A của host strict."""
    reply = _ask(proxy, "www.google.com", tcp=tcp)
    assert reply.header.rcode == RCODE.NOERROR
    cname, addr = reply.rr[0], reply.rr[1]
    assert QTYPE[cname.rtype] == "CNAME" and str(cname.rdata) == "forcesafesearch.google.com."
    assert str(addr.rname) == "forcesafesearch.google.com." and str(addr.rdata) == UPSTREAM_IP
    assert "forcesafesearch.google.com." in upstream[0].queries
    assert "www.google.com." not in upstream[0].queries


def test_safesearch_youtube_and_plain_google_services(proxy: DnsProxy) -> None:
    """F2-5: YouTube → restrict.youtube.com; mail.google.com không bị đổi."""
    yt = _ask(proxy, "www.youtube.com")
    assert str(yt.rr[0].rdata) == "restrict.youtube.com."
    assert _ips(_ask(proxy, "mail.google.com")) == [UPSTREAM_IP]


def test_doh_canary_nxdomain_over_udp(proxy: DnsProxy, upstream: tuple[FakeUpstream, int]) -> None:
    """F2-6: use-application-dns.net → NXDOMAIN, không hỏi upstream."""
    reply = _ask(proxy, "use-application-dns.net")
    assert reply.header.rcode == RCODE.NXDOMAIN and reply.rr == []
    assert "use-application-dns.net." not in upstream[0].queries


def test_not_enforcing_forwards_everything_and_records_nothing(
    proxy: DnsProxy, sinks: tuple[list[dict[str, Any]], list[BlockNotice]]
) -> None:
    """F5-9: mất icon khay → bộ lọc DNS chỉ chuyển tiếp: không chặn, không ghi sự kiện/thông báo;
    icon hiện lại → chặn tiếp."""
    events, notices = sinks
    proxy.set_enforcing(False)
    assert _ips(_ask(proxy, "www.facebook.com")) == [UPSTREAM_IP]
    assert events == [] and notices == []
    proxy.set_enforcing(True)
    assert _ips(_ask(proxy, "www.tiktok.com")) == [BLOCKED_V4]
