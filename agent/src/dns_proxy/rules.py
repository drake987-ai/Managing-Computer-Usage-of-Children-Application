"""Pure DNS filtering decision (F2-3, F2-4, NT4, NT6).

Order, first match wins:

1. **NT6 emergency allowlist** (built in, not part of any policy) → allow, always.
2. Parent's ``domains.allow`` / ``domains.block`` — the most specific listed domain decides
   (``allow: hoc.example.test`` beats ``block: example.test``); allow wins a tie.
3. Blocked category (``categories_blocked``) of the registrable domain → block.
4. Otherwise → forward upstream.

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


@dataclass(frozen=True)
class BlockReason:
    code: str  # domain_rule | category
    message: str  # short Vietnamese sentence for the child (NT4)
    set_by: str  # who set the rule (NT4)
    category: str | None = None


@dataclass(frozen=True)
class Verdict:
    action: Action
    host: str
    domain: str  # registrable domain: the only thing that may go into an event (F3-1)
    rule: str  # emergency | allow_rule | block_rule | category | default
    reason: BlockReason | None = None


def _data_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


@cache
def load_categories() -> Mapping[str, str]:
    """Registrable domain → category, from the copy of the server's ``categories.csv``."""
    text = CATEGORIES_PATH.read_text(encoding="utf-8")
    return {
        row["domain"].strip(): row["category"].strip() for row in csv.DictReader(_data_lines(text))
    }


@cache
def load_emergency_allowlist() -> frozenset[str]:
    text = EMERGENCY_ALLOWLIST_PATH.read_text(encoding="utf-8")
    hosts = {normalize_host(ln) for ln in _data_lines(text)}
    return frozenset(h for h in hosts if h)


def _domain_set(values: Iterable[Any]) -> frozenset[str]:
    return frozenset(h for v in values if isinstance(v, str) and (h := normalize_host(v)))


@dataclass(frozen=True)
class DomainRules:
    set_by: str
    allow: frozenset[str] = frozenset()
    block: frozenset[str] = frozenset()
    blocked_categories: frozenset[str] = frozenset()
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
            blocked_categories=frozenset(c for c in cats if c in CATEGORY_NAMES),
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

        allowed = suffix_match(host, self.allow)
        blocked = suffix_match(host, self.block)
        if allowed and (not blocked or len(allowed) >= len(blocked)):
            return Verdict(Action.ALLOW, host, domain, "allow_rule")
        if blocked:
            reason = BlockReason(
                code="domain_rule",
                message=f"Trang {domain} nằm trong danh sách chặn do {self.set_by} đặt.",
                set_by=self.set_by,
            )
            return Verdict(Action.BLOCK, host, domain, "block_rule", reason)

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
        return Verdict(Action.ALLOW, host, domain, "default")
