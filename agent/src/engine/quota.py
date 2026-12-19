"""Daily quota and app-group budgets (F1-1, F1-6, D-017).

* The daily quota counts **all** real usage (F1-3), study apps included (D-017). It is
  `quota.weekday_min` Monday–Friday and `quota.weekend_min` Saturday–Sunday, plus minutes a
  parent granted today (`add_minutes`, D-016).
* An app group with `budget_min` is a **sub-limit** inside the daily quota (e.g. games ≤ 45′);
  `budget_min = null` means no sub-limit, the time still counts toward the daily quota.

Usage comes from the `counters` table: bucket `daily` + one bucket per group id, keyed by the
trusted `day_key` (M6).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

DAILY_BUCKET = "daily"


@dataclass(frozen=True)
class QuotaStatus:
    bucket: str  # "daily" or an app group id (also the event subject of quota_warning)
    limit_sec: float
    used_sec: float

    @property
    def remaining_sec(self) -> float:
        return max(0.0, self.limit_sec - self.used_sec)

    @property
    def exhausted(self) -> bool:
        return self.used_sec >= self.limit_sec


def is_weekend(local: datetime) -> bool:
    return local.weekday() >= 5


def _minutes(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0  # fail closed on a malformed (but signed) value
    return value


def daily_limit_sec(body: Mapping[str, Any], local: datetime, bonus_sec: float = 0.0) -> float:
    quota = body.get("quota") or {}
    key = "weekend_min" if is_weekend(local) else "weekday_min"
    return _minutes(quota.get(key)) * 60.0 + max(0.0, bonus_sec)


def daily_status(
    body: Mapping[str, Any],
    local: datetime,
    usage: Mapping[str, float],
    bonus_sec: float = 0.0,
) -> QuotaStatus:
    return QuotaStatus(
        DAILY_BUCKET,
        daily_limit_sec(body, local, bonus_sec),
        float(usage.get(DAILY_BUCKET, 0.0)),
    )


def group_statuses(body: Mapping[str, Any], usage: Mapping[str, float]) -> dict[str, QuotaStatus]:
    """Groups that have a budget (sub-limit). Groups without one are not limited."""
    result: dict[str, QuotaStatus] = {}
    for group in body.get("app_groups") or []:
        gid, budget = group.get("id"), group.get("budget_min")
        if not isinstance(gid, str) or budget is None or gid == DAILY_BUCKET:
            continue
        result[gid] = QuotaStatus(gid, _minutes(budget) * 60.0, float(usage.get(gid, 0.0)))
    return result


def match_group(body: Mapping[str, Any], name: str | None, sha256: str | None) -> str | None:
    """Group id of an executable (by SHA-256 first — rename-proof — then by file name)."""
    name = name.lower() if name else None
    sha256 = sha256.lower() if sha256 else None
    groups = [g for g in body.get("app_groups") or [] if isinstance(g.get("id"), str)]
    if sha256:
        for group in groups:
            if any(m.get("sha256") == sha256 for m in group.get("match") or []):
                return group["id"]
    if name:
        for group in groups:
            if any(m.get("name") == name for m in group.get("match") or []):
                return group["id"]
    return None


def exempt_groups(body: Mapping[str, Any]) -> frozenset[str]:
    """Group ids marked ``exempt_from_daily: true`` (independent counter, e.g. study)."""
    out: set[str] = set()
    for group in body.get("app_groups") or []:
        if not isinstance(group, Mapping):
            continue
        gid = group.get("id")
        if isinstance(gid, str) and gid != DAILY_BUCKET and group.get("exempt_from_daily") is True:
            out.add(gid)
    return frozenset(out)


def is_exempt_from_daily(body: Mapping[str, Any], group_id: str | None) -> bool:
    """True when ``group_id`` runs on an independent counter exempt from the daily quota."""
    return bool(group_id and group_id in exempt_groups(body))
