"""Local DNS proxy (F2-3): dnslib over UDP + TCP on 127.0.0.1, filtering by ``DomainRules``.

* Blocked name → ``A 0.0.0.0`` / ``AAAA ::`` (other types: empty NOERROR) with a short TTL,
  plus a tray notice with the reason and who set the rule (D-006, NT4) — at most once per
  domain per minute, and a ``blocked_domain`` event.
* Allowed name → forwarded to the configured upstream resolvers (timeout, next one on
  failure, SERVFAIL if all fail) with a small TTL-capped cache.
* Events carry only the registrable domain (F3-1, NT2); ``domain_query`` is de-duplicated
  per domain per window. Nothing is logged: dnslib's default logger is replaced.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from dnslib import AAAA, CNAME, QTYPE, RCODE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSLogger, DNSServer

from dns_proxy.hosts import normalize_host
from dns_proxy.rules import Action, DomainRules, Verdict
from storage.store import new_event

log = logging.getLogger(__name__)

DEV_PORT = 15353
PROD_PORT = 53
BLOCKED_V4 = "0.0.0.0"  # noqa: S104 — an answer, not a bind address (D-006)
BLOCKED_V6 = "::"
LISTEN_V4, LISTEN_V6 = "127.0.0.1", "::1"  # the adapters get both (winapi.netdns.LOCAL_DNS)
BLOCK_TTL = 30
SAFESEARCH_TTL = 300  # seconds: an unblock by the parent shows up quickly
QUERY_EVENT_WINDOW = 300.0  # one domain_query per domain per 5 minutes (data minimization)
NOTICE_WINDOW = 60.0  # D-006: at most one tray notice per domain per minute

EventSink = Callable[[dict[str, Any]], Any]


@dataclass(frozen=True)
class BlockNotice:
    """What the tray shows when a site is blocked (NT4, D-006)."""

    domain: str
    message: str
    set_by: str
    category: str | None = None


NoticeSink = Callable[[BlockNotice], Any]


@dataclass(frozen=True)
class ProxyConfig:
    upstreams: tuple[tuple[str, int], ...]
    listen_host: str = "127.0.0.1"
    port: int = PROD_PORT
    timeout: float = 2.0
    cache_max_ttl: int = 60
    cache_size: int = 2048

    def __post_init__(self) -> None:
        if not self.upstreams:
            raise ValueError("cần ít nhất một máy chủ DNS upstream")
        for host, port in self.upstreams:
            if port == self.port and host in {self.listen_host, "127.0.0.1", "localhost", "::1"}:
                raise ValueError("upstream trỏ về chính proxy → vòng lặp")


def _quiet_logger() -> DNSLogger:
    """NT2: never print query names or packets."""
    return DNSLogger(log="-request,-reply,-truncated,-error,-recv,-send,-data", logf=_discard)


def _discard(_message: str) -> None:
    return None


class TtlCache:
    """Small LRU of upstream answers, TTL capped so rule changes and records stay fresh."""

    def __init__(self, max_ttl: int, size: int, clock: Callable[[], float] = time.monotonic):
        self.max_ttl, self.size, self.clock = max_ttl, size, clock
        self._items: OrderedDict[tuple[str, int, int], tuple[float, bytes]] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def key(request: DNSRecord) -> tuple[str, int, int]:
        q = request.q
        return (str(q.qname).lower(), int(q.qtype), int(q.qclass))

    def get(self, request: DNSRecord) -> DNSRecord | None:
        k = self.key(request)
        with self._lock:
            item = self._items.get(k)
            if item is None:
                return None
            if item[0] <= self.clock():
                del self._items[k]
                return None
            self._items.move_to_end(k)
            packet = item[1]
        reply = DNSRecord.parse(packet)
        reply.header.id = request.header.id
        return reply

    def put(self, request: DNSRecord, reply: DNSRecord) -> None:
        if reply.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN) or reply.header.tc:
            return
        ttls = [rr.ttl for rr in (*reply.rr, *reply.auth)]
        ttl = min([self.max_ttl, *ttls]) if ttls else min(self.max_ttl, 30)
        if ttl <= 0:
            return
        with self._lock:
            self._items[self.key(request)] = (self.clock() + ttl, reply.pack())
            self._items.move_to_end(self.key(request))
            while len(self._items) > self.size:
                self._items.popitem(last=False)


class DnsActivity:
    """Turns verdicts into F3-1 events and throttled tray notices."""

    def __init__(
        self,
        events: EventSink | None = None,
        notices: NoticeSink | None = None,
        clock: Callable[[], float] = time.time,
        query_window: float = QUERY_EVENT_WINDOW,
        notice_window: float = NOTICE_WINDOW,
    ) -> None:
        self.events, self.notices, self.clock = events, notices, clock
        self.query_window, self.notice_window = query_window, notice_window
        self._last_query: dict[str, float] = {}
        self._last_block: dict[str, float] = {}
        self._lock = threading.Lock()

    def _due(self, seen: dict[str, float], domain: str, now: float, window: float) -> bool:
        with self._lock:
            last = seen.get(domain)
            if last is not None and 0 <= now - last < window:
                return False
            seen[domain] = now
            if len(seen) > 10_000:  # bound memory; old entries are the least useful
                for d in list(seen)[:5_000]:
                    del seen[d]
            return True

    def record(self, verdict: Verdict, policy_id: int | None) -> None:
        now = self.clock()
        if verdict.action is Action.BLOCK:
            if not self._due(self._last_block, verdict.domain, now, self.notice_window):
                return
            if self.events:
                self.events(new_event(now, "blocked_domain", verdict.domain, 0, policy_id))
            if self.notices and verdict.reason:
                r = verdict.reason
                self.notices(BlockNotice(verdict.domain, r.message, r.set_by, r.category))
        elif self.events and self._due(self._last_query, verdict.domain, now, self.query_window):
            self.events(new_event(now, "domain_query", verdict.domain, 0, policy_id))


class FilteringResolver(BaseResolver):
    def __init__(
        self,
        config: ProxyConfig,
        rules: DomainRules,
        activity: DnsActivity | None = None,
        policy_id: int | None = None,
    ) -> None:
        self.config = config
        self.rules = rules
        self.policy_id = policy_id
        self.activity = activity or DnsActivity()
        self.cache = TtlCache(config.cache_max_ttl, config.cache_size)
        self.enforcing = True  # False while the tray icon is missing (F5-9): plain forwarder

    def set_rules(self, rules: DomainRules, policy_id: int | None) -> None:
        self.rules, self.policy_id = rules, policy_id  # plain assignment: atomic for readers

    # --- dnslib entry point -----------------------------------------------------------
    def resolve(self, request: DNSRecord, handler: Any) -> DNSRecord:
        tcp = getattr(handler, "protocol", "udp") == "tcp"
        host = normalize_host(str(request.q.qname))
        if host is None:  # root, single-label names: nothing to filter, nothing to record
            return self.forward(request, tcp)
        if not self.enforcing:  # F5-9: no icon → no filtering and nothing recorded
            return self.forward(request, tcp)
        rules, policy_id = self.rules, self.policy_id
        verdict = rules.decide(host)
        if verdict.action is Action.NXDOMAIN:  # DoH canary: asked by the browser, not the child
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply
        try:
            self.activity.record(verdict, policy_id)
        except Exception as exc:  # noqa: BLE001 — reporting must never break name resolution
            log.warning("ghi sự kiện DNS lỗi: %s", type(exc).__name__)  # no names (NT2)
        if verdict.action is Action.BLOCK:
            return self.blocked_reply(request)
        if verdict.action is Action.SAFESEARCH and verdict.target:
            return self.safesearch_reply(request, verdict.target, tcp)
        return self.forward(request, tcp)

    def safesearch_reply(self, request: DNSRecord, target: str, tcp: bool) -> DNSRecord:
        """F2-5: ``qname CNAME <strict host>`` followed by the strict host's own records."""
        qname, qtype = request.q.qname, request.q.qtype
        reply = request.reply()
        reply.add_answer(RR(qname, QTYPE.CNAME, rdata=CNAME(target), ttl=SAFESEARCH_TTL))
        if qtype == QTYPE.CNAME:
            return reply
        sub = DNSRecord.question(target, QTYPE[qtype])
        answer = self.forward(sub, tcp)
        if answer.header.rcode != RCODE.NOERROR:
            reply.header.rcode = answer.header.rcode
            return reply
        for rr in answer.rr:
            reply.add_answer(rr)
        return reply

    @staticmethod
    def blocked_reply(request: DNSRecord) -> DNSRecord:
        reply = request.reply()
        qname, qtype = request.q.qname, request.q.qtype
        if qtype == QTYPE.A:
            reply.add_answer(RR(qname, QTYPE.A, rdata=A(BLOCKED_V4), ttl=BLOCK_TTL))
        elif qtype == QTYPE.AAAA:
            reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA(BLOCKED_V6), ttl=BLOCK_TTL))
        return reply

    def forward(self, request: DNSRecord, tcp: bool) -> DNSRecord:
        cached = self.cache.get(request)
        if cached is not None:
            return cached
        for host, port in self.config.upstreams:
            try:
                packet = request.send(host, port, tcp=tcp, timeout=self.config.timeout)
                reply = DNSRecord.parse(packet)
            except Exception as exc:  # noqa: BLE001 — timeout, refused, garbage: try the next one
                log.debug("upstream %s:%d lỗi: %s", host, port, type(exc).__name__)
                continue
            if reply.header.id != request.header.id:
                continue
            self.cache.put(request, reply)
            return reply
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply


class DnsProxy:
    """UDP + TCP listeners sharing one resolver. ``start`` / ``stop`` / ``update_rules``.

    On 127.0.0.1 with a fixed port it also answers on ::1 (best effort: IPv6 may be off)."""

    def __init__(
        self,
        config: ProxyConfig,
        rules: DomainRules | None = None,
        activity: DnsActivity | None = None,
        policy_id: int | None = None,
    ) -> None:
        self.config = config
        self.resolver = FilteringResolver(
            config, rules or DomainRules.emergency_only(), activity, policy_id
        )
        self._servers: list[DNSServer] = []

    def update_rules(self, rules: DomainRules, policy_id: int | None = None) -> None:
        self.resolver.set_rules(rules, policy_id)

    def update_from_policy(self, body: Mapping[str, Any], set_by: str, policy_id: int) -> None:
        self.update_rules(DomainRules.from_policy(body, set_by), policy_id)

    def set_enforcing(self, enforcing: bool) -> None:
        self.resolver.enforcing = enforcing

    def start(self) -> None:
        if self._servers:
            return
        self._listen(self.config.listen_host)
        if self.config.listen_host == LISTEN_V4 and self.config.port:
            try:
                self._listen(LISTEN_V6)
            except OSError as exc:  # no IPv6 on this computer: 127.0.0.1 is enough
                log.warning("bộ lọc DNS không nghe được ở ::1: %s", type(exc).__name__)

    def _listen(self, host: str) -> None:
        logger = _quiet_logger()
        for tcp in (False, True):
            server = DNSServer(
                self.resolver, address=host, port=self.config.port, tcp=tcp, logger=logger
            )
            server.start_thread()
            self._servers.append(server)

    @property
    def ports(self) -> tuple[int, int]:
        """(udp, tcp) ports actually bound — differ only when configured with port 0 (tests)."""
        udp, tcp = (s.server.server_address[1] for s in self._servers[:2])
        return udp, tcp

    def stop(self) -> None:
        for server in self._servers:
            server.stop()
            server.server.server_close()
        self._servers.clear()
