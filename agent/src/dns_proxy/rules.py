"""Pure DNS filtering decision (F2-3, F2-4, NT4, NT6).

Order, first match wins:

1. **NT6 emergency allowlist** (built in, not part of any policy) → allow, always.
1b. ``doh_block`` (F2-6): Firefox's canary ``use-application-dns.net`` → NXDOMAIN, so the
    browser keeps using the system resolver.
2. Parent's ``domains.allow`` / ``domains.block`` — the most specific listed domain decides
   (``allow: hoc.example.test`` beats ``block: example.test``); allow wins a tie.
2b. ``doh_block``: known DNS-over-HTTPS endpoints (``data/doh_endpoints.txt``) → block, so a
    browser cannot skip this filter (F2-6).
3. Blocked category (``categories_blocked``) of the registrable domain → block.
4. SafeSearch (``safesearch: true``, F2-5): the search/video front door of Google, Bing,
   YouTube and DuckDuckGo is answered with a CNAME to the provider's strict host. A blocked
   name stays blocked; an explicitly allowed one still gets SafeSearch.
5. Otherwise → forward upstream.

Every block carries a short Vietnamese reason and who set the rule (NT4); the proxy answers
``0.0.0.0``/``::`` and the tray explains the block (D-006).
"""

from __future__ import annotations

import csv
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any

from dns_proxy.hosts import normalize_host, registrable_domain, suffix_match

DATA_DIR = Path(__file__).resolve().parent / "data"
CATEGORIES_PATH = DATA_DIR / "categories.csv"
EMERGENCY_ALLOWLIST_PATH = DATA_DIR / "emergency_allowlist.txt"
DOH_ENDPOINTS_PATH = DATA_DIR / "doh_endpoints.txt"
DOH_CANARY = "use-application-dns.net"

CATEGORY_NAMES: Mapping[str, str] = {
    "education": "học tập",
    "entertainment": "giải trí",
    "social": "mạng xã hội",
    "games": "trò chơi",
    "age_inappropriate": "không hợp lứa tuổi",
    "uncategorized": "chưa phân loại",
}


class Action(StrEnum):
    ALLOW = "allow"  # forward upstream
    BLOCK = "block"  # 0.0.0.0 / :: + tray notice (D-006)
    SAFESEARCH = "safesearch"  # CNAME to the provider's strict host (F2-5)
    NXDOMAIN = "nxdomain"  # DoH canary (F2-6)


# F2-5: exact host names (not suffixes: mail.google.com must keep working) → strict host
# documented by each provider for network-level SafeSearch.
SAFESEARCH_CNAMES: Mapping[str, str] = {
    **{
        h: "forcesafesearch.google.com"
        for tld in ("com", "com.vn", "co.uk", "co.jp", "com.au", "com.sg", "co.kr")
        for h in (f"google.{tld}", f"www.google.{tld}")
    },
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    **{
        h: "restrict.youtube.com"
        for h in (
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "www.youtube-nocookie.com",
        )
    },
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
}


@dataclass(frozen=True)
class BlockReason:
    code: str  # domain_rule | doh | category
    message: str  # short Vietnamese sentence for the child (NT4)
    set_by: str  # who set the rule (NT4)
    category: str | None = None


@dataclass(frozen=True)
class Verdict:
    action: Action
    host: str
    domain: str  # registrable domain: the only thing that may go into an event (F3-1)
    # emergency | doh_canary | allow_rule | block_rule | doh | category | safesearch | default
    rule: str
    reason: BlockReason | None = None
    target: str | None = None  # SafeSearch CNAME target


def _data_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


@cache
def load_categories() -> Mapping[str, str]:
    """Registrable domain → category, from the copy of the server's ``categories.csv``."""
    text = CATEGORIES_PATH.read_text(encoding="utf-8")
    return {
        row["domain"].strip(): row["category"].strip() for row in csv.DictReader(_data_lines(text))
    }


def _host_file(path: Path) -> frozenset[str]:
    hosts = {normalize_host(ln) for ln in _data_lines(path.read_text(encoding="utf-8"))}
    return frozenset(h for h in hosts if h)


@cache
def load_emergency_allowlist() -> frozenset[str]:
    return _host_file(EMERGENCY_ALLOWLIST_PATH)


@cache
def load_doh_endpoints() -> frozenset[str]:
    return _host_file(DOH_ENDPOINTS_PATH)


def _domain_set(values: Iterable[Any]) -> frozenset[str]:
    return frozenset(h for v in values if isinstance(v, str) and (h := normalize_host(v)))


def _keyword_set(values: Iterable[Any]) -> frozenset[str]:
    out: set[str] = set()
    for v in values:
        if isinstance(v, str):
            kw = v.strip().lower()
            if len(kw) >= 3 and "/" not in kw and " " not in kw and ":" not in kw:
                out.add(kw)
    return frozenset(out)


@dataclass(frozen=True)
class DomainRules:
    set_by: str
    allow: frozenset[str] = frozenset()
    block: frozenset[str] = frozenset()
    blocked_keywords: frozenset[str] = frozenset()
    blocked_categories: frozenset[str] = frozenset()
    safesearch: bool = False
    doh_block: bool = False
    doh_endpoints: frozenset[str] = field(default_factory=frozenset, repr=False)
    categories: Mapping[str, str] = field(default_factory=dict, repr=False)
    emergency: frozenset[str] = field(default_factory=frozenset, repr=False)

    @classmethod
    def from_policy(
        cls,
        body: Mapping[str, Any],
        set_by: str,
        categories: Mapping[str, str] | None = None,
        emergency: frozenset[str] | None = None,
    ) -> DomainRules:
        """Build from a *verified* policy body (``SignedPolicy.body``)."""
        domains = body.get("domains") or {}
        cats = body.get("categories_blocked") or []
        return cls(
            set_by=set_by,
            allow=_domain_set(domains.get("allow") or []),
            block=_domain_set(domains.get("block") or []),
            blocked_keywords=_keyword_set(domains.get("keywords") or []),
            blocked_categories=frozenset(c for c in cats if c in CATEGORY_NAMES),
            safesearch=body.get("safesearch") is True,
            doh_block=body.get("doh_block") is True,
            doh_endpoints=load_doh_endpoints(),
            categories=load_categories() if categories is None else categories,
            emergency=load_emergency_allowlist() if emergency is None else emergency,
        )

    @classmethod
    def emergency_only(cls) -> DomainRules:
        """Before any policy arrives: no blocking yet, NT6 list still active."""
        return cls(set_by="", categories=load_categories(), emergency=load_emergency_allowlist())

    def category_of(self, host: str) -> str:
        return self.categories.get(registrable_domain(host), "uncategorized")

    def decide(self, host: str) -> Verdict:
        """``host`` must be normalized (see :func:`dns_proxy.hosts.normalize_host`)."""
        domain = registrable_domain(host)
        if suffix_match(host, self.emergency):
            return Verdict(Action.ALLOW, host, domain, "emergency")
        if self.doh_block and host == DOH_CANARY:
            return Verdict(Action.NXDOMAIN, host, domain, "doh_canary")

        allowed = suffix_match(host, self.allow)
        blocked = suffix_match(host, self.block)
        if allowed and (not blocked or len(allowed) >= len(blocked)):
            return self._allow(host, domain, "allow_rule")
        if blocked:
            reason = BlockReason(
                code="domain_rule",
                message=f"Trang {domain} nằm trong danh sách chặn do {self.set_by} đặt.",
                set_by=self.set_by,
            )
            return Verdict(Action.BLOCK, host, domain, "block_rule", reason)
        if self.doh_block and suffix_match(host, self.doh_endpoints):
            reason = BlockReason(
                code="doh",
                message=f"Máy chủ DNS mã hóa {domain} bị chặn để bộ lọc an toàn do "
                f"{self.set_by} bật luôn hoạt động.",
                set_by=self.set_by,
            )
            return Verdict(Action.BLOCK, host, domain, "doh", reason)

        category = self.category_of(host)
        if category in self.blocked_categories:
            name = CATEGORY_NAMES[category]
            reason = BlockReason(
                code="category",
                message=f"Trang {domain} thuộc nhóm {name}, đang bị chặn theo luật của "
                f"{self.set_by}.",
                set_by=self.set_by,
                category=category,
            )
            return Verdict(Action.BLOCK, host, domain, "category", reason)

        for kw in sorted(self.blocked_keywords):
            if kw in host:
                reason = BlockReason(
                    code="domain_keyword",
                    message=(
                        f"Trang {domain} chứa từ khóa bị chặn “{kw}” theo luật của {self.set_by}."
                    ),
                    set_by=self.set_by,
                )
                return Verdict(Action.BLOCK, host, domain, "domain_keyword", reason)
        return self._allow(host, domain, "default")

    def _allow(self, host: str, domain: str, rule: str) -> Verdict:
        target = SAFESEARCH_CNAMES.get(host) if self.safesearch else None
        if target:
            return Verdict(Action.SAFESEARCH, host, domain, "safesearch", target=target)
        return Verdict(Action.ALLOW, host, domain, rule)
