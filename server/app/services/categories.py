"""Domain categories (F2-4) and the NT6 emergency allowlist, loaded from ``app/data``.

``categories.csv`` holds registrable domains ("tên miền cấp hai") in the 6 groups; the
``age_inappropriate`` group may only contain simulated names under the reserved TLDs
``.test``/``.example``/``.invalid`` (F2-9). ``emergency_allowlist.txt`` is the built-in
NT6 list: it is not part of any policy and always wins over every rule.
"""

from __future__ import annotations

import csv
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.domains import normalize_host, registrable_domain
from app.db.models import CATEGORIES, Category

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
CATEGORIES_PATH = DATA_DIR / "categories.csv"
EMERGENCY_ALLOWLIST_PATH = DATA_DIR / "emergency_allowlist.txt"

RESERVED_TLDS: frozenset[str] = frozenset({"test", "example", "invalid"})
SOURCES: frozenset[str] = frozenset({"manual", "simulated"})
# example.com/.org/.net are IANA-reserved (RFC 2606) even though their TLD is real.
_IANA_EXAMPLE: frozenset[str] = frozenset({"example.com", "example.org", "example.net"})


@dataclass(frozen=True)
class CategoryEntry:
    domain: str
    category: str
    source: str


def is_reserved(domain: str) -> bool:
    """True for RFC 2606/6761 names that can never reach a real site (F2-9)."""
    return domain.rsplit(".", 1)[-1] in RESERVED_TLDS


def _data_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def parse_categories(text: str) -> list[CategoryEntry]:
    """Parse and validate the CSV; raise ``ValueError`` on any bad or unsafe row."""
    rows = list(csv.DictReader(_data_lines(text)))
    entries: list[CategoryEntry] = []
    seen: set[str] = set()
    for n, row in enumerate(rows, start=2):
        raw = (row.get("domain") or "").strip()
        domain = normalize_host(raw)
        category = (row.get("category") or "").strip()
        source = (row.get("source") or "").strip()
        if domain is None or domain != raw or registrable_domain(domain) != domain:
            raise ValueError(f"dòng {n}: '{raw}' không phải tên miền cấp hai chuẩn hóa")
        if category not in CATEGORIES:
            raise ValueError(f"dòng {n}: nhóm '{category}' không hợp lệ")
        if source not in SOURCES:
            raise ValueError(f"dòng {n}: nguồn '{source}' không hợp lệ")
        if category == "age_inappropriate" and not is_reserved(domain):
            raise ValueError(f"dòng {n}: nhóm age_inappropriate chỉ được dùng miền mô phỏng")
        if (source == "simulated") != is_reserved(domain) and domain not in _IANA_EXAMPLE:
            raise ValueError(f"dòng {n}: nguồn '{source}' không khớp với '{domain}'")
        if domain in seen:
            raise ValueError(f"dòng {n}: '{domain}' bị trùng")
        seen.add(domain)
        entries.append(CategoryEntry(domain, category, source))
    return entries


def parse_allowlist(text: str) -> frozenset[str]:
    domains: set[str] = set()
    for line in _data_lines(text):
        host = normalize_host(line)
        if host is None or host != line.strip():
            raise ValueError(f"'{line.strip()}' không phải tên miền hợp lệ")
        domains.add(host)
    return frozenset(domains)


@cache
def load_categories() -> tuple[CategoryEntry, ...]:
    return tuple(parse_categories(CATEGORIES_PATH.read_text(encoding="utf-8")))


@cache
def load_emergency_allowlist() -> frozenset[str]:
    return parse_allowlist(EMERGENCY_ALLOWLIST_PATH.read_text(encoding="utf-8"))


def suffix_match(host: str, domains: Iterable[str]) -> str | None:
    """Return the listed domain that ``host`` equals or is a subdomain of (else None)."""
    labels = host.split(".")
    candidates = {".".join(labels[i:]) for i in range(len(labels))}
    hits = candidates.intersection(domains)
    return max(hits, key=len) if hits else None


def is_emergency(host: str) -> bool:
    """NT6: ``host`` (normalized) is on the emergency allowlist or under one of its domains."""
    return suffix_match(host, load_emergency_allowlist()) is not None


def sync_categories(session: Session) -> int:
    """Insert rows of ``categories.csv`` missing from the ``category`` table (idempotent).

    Existing rows are left untouched, so an admin's later change is not overwritten.
    Returns the number of rows added. Caller commits.
    """
    have = set(session.scalars(select(Category.domain)))
    added = 0
    for e in load_categories():
        if e.domain not in have:
            session.add(Category(domain=e.domain, category=e.category, source=e.source))
            added += 1
    session.flush()
    return added
