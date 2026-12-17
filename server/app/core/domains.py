"""Host name checks and registrable-domain reduction (F3-1, NT2).

Events may only carry a *registrable* domain ("tên miền cấp hai"), never a URL or a full
host name. The public-suffix knowledge here is a small built-in list (no download, CAM3)
covering the suffixes that matter for Vietnamese users; any other name keeps its last two
labels, which errs on the side of storing *less*.
"""

from __future__ import annotations

import re

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+[a-z0-9-]{{2,63}}$")

# Second-level public suffixes under which the registrable domain has three labels.
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        # Viet Nam (VNNIC)
        *(
            f"{sld}.vn"
            for sld in (
                "com", "net", "org", "edu", "gov", "int", "ac", "biz", "info", "name",
                "pro", "health", "mil",
            )
        ),
        # Common elsewhere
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
    """Lower-case host name without trailing dot; None if it is not a plain host name."""
    host = value.strip().lower().rstrip(".")
    return host if _HOST_RE.match(host) else None


def registrable_domain(host: str) -> str:
    """``www.hoc.example.com.vn`` → ``example.com.vn``; ``a.b.example.test`` → ``example.test``.

    ``host`` must already be normalized (see :func:`normalize_host`).
    """
    labels = host.split(".")
    keep = 3 if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES else 2
    return ".".join(labels[-keep:])
