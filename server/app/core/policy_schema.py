"""Policy body schema (PROTOCOL "Chính sách", F4-3, F2-4).

Strict on purpose: unknown fields are refused (``extra="forbid"``), so a policy can only
carry rules, never personal data (NT2). Domain rules hold host names only, never URLs.
Child-facing ``reason`` texts are short Vietnamese sentences shown on block (NT4).

The NT6 emergency allowlist is deliberately *not* part of a policy: it is built into the
agent and the server and always wins, so no policy can block it.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.db.models import CATEGORIES

Category = Literal[
    "education", "entertainment", "social", "games", "age_inappropriate", "uncategorized"
]
assert set(Category.__args__) == set(CATEGORIES)  # type: ignore[attr-defined]  # keep in sync

# D-002: after offline.max_days the agent keeps enforcing the last signed policy, tells the
# child to ask a parent to reconnect, and allows a local parent unlock.
OnExpire = Literal["keep_last_signed"]

SLOTS_PER_DAY = 48  # 30-minute slots from 00:00
MINUTES_PER_DAY = 24 * 60

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)
# Hostname-only keyword filter (NT2): letters/digits/hyphens, 3..32 chars, no URL/path/query.
_KEYWORD_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
_EXE_RE = re.compile(r"^[^\\/:*?\"<>|]{1,64}\.exe$", re.IGNORECASE)
_GROUP_ID_RE = r"^[a-z][a-z0-9_]{0,23}$"
# PHC string of argon2id (passlib/argon2-cffi), e.g. $argon2id$v=19$m=65536,t=3,p=4$salt$hash
ARGON2ID_RE = r"^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]{8,}\$[A-Za-z0-9+/]{16,}$"

Minutes = Annotated[int, Field(ge=0, le=MINUTES_PER_DAY)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _check_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        raise ValueError("chỉ nhận tên miền (vd example.test), không nhận URL hay đường dẫn")
    return domain


class Quota(_Strict):
    weekday_min: Minutes
    weekend_min: Minutes


class AppMatch(_Strict):
    """Match an executable by file name and/or SHA-256 of the file (rename-proof)."""

    name: str | None = None
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("name")
    @classmethod
    def _exe(cls, v: str | None) -> str | None:
        if v is not None and not _EXE_RE.match(v):
            raise ValueError("tên app phải là tên file .exe, không có đường dẫn")
        return None if v is None else v.lower()

    @model_validator(mode="after")
    def _one_key(self) -> AppMatch:
        if self.name is None and self.sha256 is None:
            raise ValueError("cần name hoặc sha256")
        return self


class AppRule(AppMatch):
    reason: str | None = Field(default=None, max_length=80)  # shown to the child (NT4)


class AppRules(_Strict):
    block: list[AppRule] = Field(default_factory=list, max_length=200)
    allow: list[AppRule] = Field(default_factory=list, max_length=200)


class AppGroup(_Strict):
    id: str = Field(pattern=_GROUP_ID_RE)
    # Sub-limit inside the daily quota (D-017); None = no extra limit for the group.
    budget_min: Minutes | None = None
    match: list[AppMatch] = Field(default_factory=list, max_length=200)

    @model_validator(mode="before")
    @classmethod
    def _drop_exempt_flag(cls, v: Any) -> Any:
        """Policies stored before D-017 was enforced may carry this flag; it has no effect."""
        if isinstance(v, dict) and "exempt_from_daily" in v:
            return {k: x for k, x in v.items() if k != "exempt_from_daily"}
        return v


class DomainRules(_Strict):
    block: list[str] = Field(default_factory=list, max_length=1000)
    allow: list[str] = Field(default_factory=list, max_length=1000)
    # Optional hostname-only keywords (e.g. "bet", "casino") — never URLs or page content (NT2).
    keywords: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("block", "allow")
    @classmethod
    def _domains(cls, v: list[str]) -> list[str]:
        return sorted({_check_domain(d) for d in v})

    @field_validator("keywords")
    @classmethod
    def _keywords(cls, v: list[str]) -> list[str]:
        out: set[str] = set()
        for raw in v:
            kw = raw.strip().lower()
            if not _KEYWORD_RE.match(kw):
                raise ValueError(
                    "từ khóa tên miền chỉ gồm chữ/số/dấu gạch (3–32 ký tự), không nhận URL"
                )
            out.add(kw)
        return sorted(out)


class Offline(_Strict):
    max_days: int = Field(default=7, ge=1, le=30)
    on_expire: OnExpire = "keep_last_signed"


class PolicyBody(_Strict):
    timezone: Literal["Asia/Ho_Chi_Minh"] = "Asia/Ho_Chi_Minh"
    quota: Quota
    # 7 strings (Monday first) of 48 characters 0/1: 1 = the computer may be used.
    schedule: list[Annotated[str, Field(pattern=r"^[01]{48}$")]] = Field(min_length=7, max_length=7)
    warnings_min: list[Annotated[int, Field(ge=1, le=60)]] = Field(
        default_factory=lambda: [10, 5, 1], max_length=5
    )
    grace_sec: int = Field(default=60, ge=0, le=600)
    apps: AppRules = Field(default_factory=AppRules)
    app_groups: list[AppGroup] = Field(default_factory=list, max_length=20)
    domains: DomainRules = Field(default_factory=DomainRules)
    categories_blocked: list[Category] = Field(default_factory=list)
    safesearch: bool = True
    doh_block: bool = True
    offline: Offline = Field(default_factory=Offline)
    paused_until: datetime | None = None
    # D-002/D-025: argon2id hash of the parent's *local unlock* secret (not the login password),
    # used by the agent after `offline.max_days` without server. Set only by the server through
    # `PUT /parent/children/{id}/local-unlock`; never shown to the child or in audit values.
    local_unlock_hash: str | None = Field(default=None, pattern=ARGON2ID_RE, max_length=256)

    @field_validator("warnings_min")
    @classmethod
    def _descending(cls, v: list[int]) -> list[int]:
        return sorted(set(v), reverse=True)

    @field_validator("categories_blocked")
    @classmethod
    def _unique(cls, v: list[str]) -> list[str]:
        return sorted(set(v))

    @field_validator("paused_until")
    @classmethod
    def _utc(cls, v: datetime | None) -> datetime | None:
        if v is not None and v.tzinfo is None:
            raise ValueError("paused_until phải có múi giờ")
        return v

    @model_validator(mode="after")
    def _unique_groups(self) -> PolicyBody:
        ids = [g.id for g in self.app_groups]
        if len(ids) != len(set(ids)):
            raise ValueError("id nhóm app bị trùng")
        return self

    def to_wire(self) -> dict[str, object]:
        """JSON-ready dict; ``paused_until`` as ISO-8601 UTC with ``Z`` (PROTOCOL)."""
        data = self.model_dump(mode="json")
        if self.paused_until is not None:
            data["paused_until"] = self.paused_until.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return data
