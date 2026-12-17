"""Host name normalization and registrable-domain reduction on the agent (F3-1, NT2).

Same rules as the server's ``app/core/domains.py`` (a test keeps the two in step): the agent
is installed on its own, so it cannot import server code. Events only ever carry the
registrable domain ("tên miền cấp hai"), never a full host name or URL.
"""

from __future__ import annotations

import re

_LABEL = r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+[a-z0-9-]{{2,63}}$")

MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        *(
            f"{sld}.vn"
            for sld in (
                "com", "net", "org", "edu", "gov", "int", "ac", "biz", "info", "name",
                "pro", "health", "mil",
            )
        ),
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "edu.au", "gov.au", "net.au", "org.au",
        "co.jp", "ac.jp", "ne.jp", "or.jp",
        "co.kr", "or.kr",
        "com.cn", "edu.cn", "gov.cn", "net.cn", "org.cn",
        "com.sg", "edu.sg", "gov.sg",
        "co.th", "ac.th", "go.th",
        "com.br", "com.tw", "edu.tw", "com.hk", "co.in", "co.nz",
    }
)  # fmt: skip


def normalize_host(value: str) -> str | None:
    """Lower-case host name without trailing dot; None if it is not a plain host name.

    Unlike the server, ``_`` is accepted inside labels: real DNS queries carry names such as
    ``_dmarc.example.test`` or ``_ldap._tcp…`` and the proxy must still answer them.
    """
    host = value.strip().lower().rstrip(".")
    return host if _HOST_RE.match(host) else None


def registrable_domain(host: str) -> str:
    """``www.hoc.example.com.vn`` → ``example.com.vn``; ``a.b.example.test`` → ``example.test``."""
    labels = host.split(".")
    keep = 3 if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES else 2
    return ".".join(labels[-keep:])


def suffixes(host: str) -> list[str]:
    """``a.b.c.test`` → ``[a.b.c.test, b.c.test, c.test, test]`` (most specific first)."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def suffix_match(host: str, domains: frozenset[str] | set[str]) -> str | None:
    """The most specific listed domain that ``host`` equals or is a subdomain of."""
    for candidate in suffixes(host):
        if candidate in domains:
            return candidate
    return None
