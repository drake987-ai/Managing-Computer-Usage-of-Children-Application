"""Usage reports & CSV export shared by parent dashboard and child-view (F3-2, F3-6, NT5)."""

from __future__ import annotations

import csv
import io
from collections import defaultdict
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import ChildRequest, Event
from app.services.policy import default_policy_body, latest_policy, policy_body
from app.services.privacy_consent import get_privacy_consent

try:
    VN_TZ: tzinfo = ZoneInfo("Asia/Ho_Chi_Minh")
except ZoneInfoNotFoundError:
    VN_TZ = timezone(timedelta(hours=7), name="Asia/Ho_Chi_Minh")
WEEKDAY_LABELS = ("T2", "T3", "T4", "T5", "T6", "T7", "CN")


class DailyReportPoint(BaseModel):
    date: str
    label: str
    minutes: int
    blocked_count: int
    quota_min: int
    within_limit: bool


class AppRankOut(BaseModel):
    subject: str
    minutes: int
    launches: int
    blocked_count: int


class DomainRankOut(BaseModel):
    subject: str
    queries: int
    blocked_count: int


class BlockEventOut(BaseModel):
    ts: datetime
    type: str
    subject: str
    policy_id: int | None


class ChildReportOut(BaseModel):
    child_id: int
    days: int
    today_min: int
    quota_today_min: int
    period_total_min: int
    prev_period_total_min: int = 0
    delta_min: int = 0
    delta_pct: int | None = None
    blocked_total: int
    blocked_apps: int
    blocked_domains: int
    pending_requests: int
    streak_days: int
    terms_accepted: bool = False
    share_top_apps: bool = True
    share_top_domains: bool = True
    pending_proposals: list[str] = []
    daily: list[DailyReportPoint]
    top_apps: list[AppRankOut]
    top_domains: list[DomainRankOut]
    recent_blocks: list[BlockEventOut]


def _clamp_days(days: int) -> int:
    return max(1, min(90, int(days)))


def _csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula prefixes (=, +, -, @, tab, CR) on CSV export."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_child_report(
    db: Session,
    child_id: int,
    *,
    days: int = 7,
    now: datetime | None = None,
) -> ChildReportOut:
    """Aggregate usage charts, top 10 apps/domains, and block counts (NT2 & NT5 compliant)."""
    days = _clamp_days(days)
    now_utc = now or utcnow()
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=UTC)
    now_vn = now_utc.astimezone(VN_TZ)
    today_vn = now_vn.date()
    start_date = today_vn - timedelta(days=days - 1)
    start_utc = datetime(
        start_date.year, start_date.month, start_date.day, tzinfo=VN_TZ
    ).astimezone(UTC)

    pol_row = latest_policy(db, child_id)
    pol_body = policy_body(pol_row) if pol_row is not None else default_policy_body()

    events = list(
        db.scalars(
            select(Event)
            .where(Event.child_id == child_id, Event.ts >= start_utc)
            .order_by(Event.ts.desc(), Event.id.desc())
        )
    )

    daily_sec: dict[str, int] = defaultdict(int)
    daily_blocks: dict[str, int] = defaultdict(int)
    app_sec: dict[str, int] = defaultdict(int)
    app_launches: dict[str, int] = defaultdict(int)
    app_blocks: dict[str, int] = defaultdict(int)
    domain_queries: dict[str, int] = defaultdict(int)
    domain_blocks: dict[str, int] = defaultdict(int)

    blocked_apps = 0
    blocked_domains = 0
    recent_blocks: list[BlockEventOut] = []

    for ev in events:
        ts_utc = ev.ts if ev.ts.tzinfo is not None else ev.ts.replace(tzinfo=UTC)
        day_key = ts_utc.astimezone(VN_TZ).date().isoformat()

        if ev.type == "app_stop":
            daily_sec[day_key] += max(0, ev.duration_sec)
            app_sec[ev.subject] += max(0, ev.duration_sec)
        elif ev.type == "app_start":
            app_launches[ev.subject] += 1
            if ev.duration_sec > 0:
                daily_sec[day_key] += ev.duration_sec
                app_sec[ev.subject] += ev.duration_sec
        elif ev.type == "domain_query":
            domain_queries[ev.subject] += 1
        elif ev.type == "blocked_app":
            blocked_apps += 1
            daily_blocks[day_key] += 1
            app_blocks[ev.subject] += 1
            if len(recent_blocks) < 15:
                recent_blocks.append(
                    BlockEventOut(
                        ts=ts_utc, type=ev.type, subject=ev.subject, policy_id=ev.policy_id
                    )
                )
        elif ev.type == "blocked_domain":
            blocked_domains += 1
            daily_blocks[day_key] += 1
            domain_blocks[ev.subject] += 1
            if len(recent_blocks) < 15:
                recent_blocks.append(
                    BlockEventOut(
                        ts=ts_utc, type=ev.type, subject=ev.subject, policy_id=ev.policy_id
                    )
                )

    daily: list[DailyReportPoint] = []
    for offset in range(days):
        d = start_date + timedelta(days=offset)
        key = d.isoformat()
        quota = pol_body.quota.weekend_min if d.weekday() >= 5 else pol_body.quota.weekday_min
        mins = round(daily_sec[key] / 60)
        daily.append(
            DailyReportPoint(
                date=key,
                label=WEEKDAY_LABELS[d.weekday()],
                minutes=mins,
                blocked_count=daily_blocks[key],
                quota_min=quota,
                within_limit=mins <= quota,
            )
        )

    streak_days = 0
    for point in reversed(daily):
        if point.within_limit:
            streak_days += 1
        else:
            break

    all_apps = set(app_sec) | set(app_launches) | set(app_blocks)
    top_apps = sorted(
        (
            AppRankOut(
                subject=name,
                minutes=round(app_sec[name] / 60),
                launches=app_launches[name],
                blocked_count=app_blocks[name],
            )
            for name in all_apps
        ),
        key=lambda a: (a.minutes, a.launches, a.blocked_count, a.subject),
        reverse=True,
    )[:10]

    all_domains = set(domain_queries) | set(domain_blocks)
    top_domains = sorted(
        (
            DomainRankOut(
                subject=host,
                queries=domain_queries[host],
                blocked_count=domain_blocks[host],
            )
            for host in all_domains
        ),
        key=lambda d: (d.queries, d.blocked_count, d.subject),
        reverse=True,
    )[:10]

    pending_requests = (
        db.scalar(
            select(func.count()).where(
                ChildRequest.child_id == child_id,
                ChildRequest.status == "pending",
            )
        )
        or 0
    )

    today_point = daily[-1]
    period_total_min = sum(p.minutes for p in daily)

    # Previous-period screen time comparison (guaranteed screen-time data only)
    prev_start_date = start_date - timedelta(days=days)
    prev_start_utc = datetime(
        prev_start_date.year, prev_start_date.month, prev_start_date.day, tzinfo=VN_TZ
    ).astimezone(UTC)
    prev_sec = (
        db.scalar(
            select(func.coalesce(func.sum(Event.duration_sec), 0)).where(
                Event.child_id == child_id,
                Event.ts >= prev_start_utc,
                Event.ts < start_utc,
                Event.type.in_(("app_stop", "app_start")),
            )
        )
        or 0
    )
    prev_period_total_min = round(int(prev_sec) / 60)
    delta_min = period_total_min - prev_period_total_min
    delta_pct = (
        round((delta_min / prev_period_total_min) * 100) if prev_period_total_min > 0 else None
    )

    privacy = get_privacy_consent(db, child_id)
    if not privacy.share_top_apps:
        top_apps = []
    if not privacy.share_top_domains:
        top_domains = []

    return ChildReportOut(
        child_id=child_id,
        days=days,
        today_min=today_point.minutes,
        quota_today_min=today_point.quota_min,
        period_total_min=period_total_min,
        prev_period_total_min=prev_period_total_min,
        delta_min=delta_min,
        delta_pct=delta_pct,
        blocked_total=blocked_apps + blocked_domains,
        blocked_apps=blocked_apps,
        blocked_domains=blocked_domains,
        pending_requests=pending_requests,
        streak_days=streak_days,
        terms_accepted=privacy.terms_accepted,
        share_top_apps=privacy.share_top_apps,
        share_top_domains=privacy.share_top_domains,
        pending_proposals=privacy.pending_proposals,
        daily=daily,
        top_apps=top_apps,
        top_domains=top_domains,
        recent_blocks=recent_blocks,
    )


def export_child_report_csv(
    db: Session,
    child_id: int,
    child_nickname: str,
    *,
    days: int = 7,
    now: datetime | None = None,
) -> str:
    """Render UTF-8 BOM CSV weekly/monthly report (F3-6)."""
    report = build_child_report(db, child_id, days=days, now=now)
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)

    writer.writerow(["OpenGuard Kids — Bao cao su dung", _csv_safe(child_nickname)])
    writer.writerow(["So ngay thong ke", report.days])
    writer.writerow(["Tong thoi luong (phut)", report.period_total_min])
    writer.writerow(["So lan bi chan", report.blocked_total])
    writer.writerow([])

    writer.writerow(["Ngay", "Thu", "Thoi luong (phut)", "Han muc (phut)", "So lan bi chan"])
    for pt in report.daily:
        writer.writerow([pt.date, pt.label, pt.minutes, pt.quota_min, pt.blocked_count])

    writer.writerow([])
    writer.writerow(["Top ung dung", "Thoi luong (phut)", "So lan mo", "So lan bi chan"])
    for app in report.top_apps:
        writer.writerow([_csv_safe(app.subject), app.minutes, app.launches, app.blocked_count])

    writer.writerow([])
    writer.writerow(["Top ten mien", "So luot truy van", "So lan bi chan"])
    for dom in report.top_domains:
        writer.writerow([_csv_safe(dom.subject), dom.queries, dom.blocked_count])

    return buf.getvalue()
