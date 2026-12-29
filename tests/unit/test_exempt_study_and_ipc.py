"""Unit tests for independent study group (4B) and real Tray IPC data wiring (3A)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from app.services.policy import default_policy_body
from engine.decision import SCHEDULE, evaluate
from engine.quota import DAILY_BUCKET, is_exempt_from_daily
from engine.usage import UsageMeter
from service.ipc import IpcServer, IpcViews, TrayLink, load_emergency_domains
from storage import AgentStore
from storage.store import new_event
from tray_ui.http_client import HttpServiceClient

VN = timezone(timedelta(hours=7))


@dataclass(frozen=True)
class _Sample:
    idle_sec: float | None = 0.0
    locked: bool = False


def _policy_body() -> dict[str, Any]:
    body = default_policy_body().to_wire()
    body["app_groups"] = [
        {
            "id": "study",
            "budget_min": None,
            "exempt_from_daily": True,
            "match": [{"name": "winword.exe"}],
        },
        {
            "id": "games",
            "budget_min": 45,
            "exempt_from_daily": False,
            "match": [{"name": "game.exe"}],
        },
    ]
    return body


def test_default_policy_has_exempt_study_group() -> None:
    """F1-6: chính sách mặc định đánh dấu nhóm học tập là bộ đếm độc lập."""
    body = default_policy_body().to_wire()
    assert is_exempt_from_daily(body, "study") is True
    assert is_exempt_from_daily(body, "games") is False
    assert is_exempt_from_daily(body, None) is False


def test_usage_meter_keeps_exempt_study_independent(tmp_path: Path) -> None:
    """F1-6: giờ của nhóm học tập và trò chơi đếm độc lập; nhóm được miễn không cộng vào giờ
    ngày."""
    store = AgentStore(tmp_path / "agent.db")
    meter = UsageMeter(store)
    t0 = datetime(2026, 12, 16, 10, 0, tzinfo=VN).timestamp()

    meter.tick(t0, _Sample(), group="study", exempt_from_daily=True)
    meter.tick(t0 + 10, _Sample(), group="study", exempt_from_daily=True)
    meter.tick(t0 + 20, _Sample(), group="games", exempt_from_daily=False)

    usage = store.usage("2026-12-16")
    assert usage["study"] == 10.0
    assert usage["games"] == 10.0
    assert usage[DAILY_BUCKET] == 10.0  # only games counted toward daily, NOT study
    store.close()


def test_evaluate_does_not_lock_exempt_study_on_daily_exhaustion_but_keeps_schedule() -> None:
    """F1-6, F1-2: hết giờ ngày không khóa nhóm được miễn, nhưng ngoài lịch thì vẫn khóa."""
    body = _policy_body()
    # Wednesday 10:00 (open slot) with daily quota exhausted (90 min = 5400s)
    open_ts = datetime(2026, 12, 16, 10, 0, tzinfo=VN).timestamp()
    usage = {DAILY_BUCKET: 5400.0, "study": 1800.0}

    # In exempt study app during allowed hours -> NOT locked
    dec_study, _ = evaluate(body, "Mẹ Lan", open_ts, usage, foreground_group="study")
    assert dec_study.lock is False

    # Switch away from study -> locked because daily quota is exhausted
    dec_other, _ = evaluate(body, "Mẹ Lan", open_ts, usage, foreground_group=None)
    assert dec_other.lock is True

    # Outside schedule (22:00 bedtime) -> locked EVEN during study
    closed_ts = datetime(2026, 12, 16, 22, 0, tzinfo=VN).timestamp()
    dec_night, _ = evaluate(body, "Mẹ Lan", closed_ts, usage, foreground_group="study")
    assert dec_night.lock is True
    assert dec_night.lock_reason is not None and dec_night.lock_reason.code == SCHEDULE


class _FakePolicy:
    def __init__(self, body: dict[str, Any]) -> None:
        self.policy_id = 1
        self.version = 3
        self.set_by = "Mẹ Lan"
        self.body = body


class _FakePolicies:
    def __init__(self, body: dict[str, Any]) -> None:
        self.current = _FakePolicy(body)


class _FakeTimekeeper:
    def __init__(self, now_ts: float) -> None:
        self._now = now_ts

    def now(self) -> float:
        return self._now


class _FakeRuntime:
    def __init__(self, store: AgentStore, body: dict[str, Any], now_ts: float) -> None:
        self.store = store
        self.policies = _FakePolicies(body)
        self.timekeeper = _FakeTimekeeper(now_ts)
        self.decision, _ = evaluate(
            body, "Mẹ Lan", now_ts, store.usage("2026-12-16"), foreground_group="study"
        )


def test_ipc_wires_real_history_top_items_audit_and_nt6_to_tray(tmp_path: Path) -> None:
    """F3-3, NT5, NT6, F3-7: tray nhận lịch sử, top app/miền, nhật ký luật, tài nguyên khẩn cấp,
    nhắc nghỉ."""
    body = _policy_body()
    now_ts = datetime(2026, 12, 16, 10, 0, tzinfo=VN).timestamp()
    store = AgentStore(tmp_path / "agent.db")
    store.add_usage("2026-12-15", DAILY_BUCKET, 3600.0)
    store.add_usage("2026-12-15", "study", 1800.0)
    store.add_usage("2026-12-16", DAILY_BUCKET, 1200.0)
    store.add_usage("2026-12-16", "study", 50 * 60.0)  # 50m study -> triggers 45m rest reminder!
    store.save_policy(
        3,
        json.dumps({"set_by": "Mẹ Lan", "body": body}),
        "sig-placeholder",
        now_ts - 600,
    )
    store.enqueue_event(new_event(now_ts, "domain_query", "vnedu.vn", 0, 1))
    store.enqueue_event(new_event(now_ts, "domain_query", "vnedu.vn", 0, 1))

    now_mono = [100.0]
    link = TrayLink(monotonic=lambda: now_mono[0])
    link.heartbeat(0.0, "winword.exe")
    now_mono[0] = 105.0
    link.heartbeat(0.0, "winword.exe")
    link.record_domain("moet.gov.vn")

    rt = _FakeRuntime(store, body, now_ts)
    views = IpcViews(rt, link)
    ipc = IpcServer(views, token="test-token-123")
    ipc.write_file(tmp_path)
    ipc.start()
    try:
        client = HttpServiceClient(tmp_path, monotonic=lambda: now_mono[0])
        snap = client.get_snapshot()

        # History populated from agent.db counters
        assert [d.date_str for d in snap.daily_history] == ["2026-12-15", "2026-12-16"]
        assert snap.daily_history[-1].study_min == 50

        # Exempt study group flagged & study rest reminder triggered (>= 45 min)
        study_grp = next(g for g in snap.app_groups if g.group_id == "study")
        assert study_grp.exempt_from_daily is True
        assert snap.study_session_min == 50
        assert snap.study_break_due is True

        # Acknowledging rest resets study break reminder
        client.acknowledge_eye_rest()
        snap2 = client.get_snapshot()
        assert snap2.study_break_due is False

        # Top apps, top domains, audit logs, and NT6 school domains all populated
        assert any(a.name == "winword.exe" and a.category == "Học tập" for a in snap.top_apps)
        assert any(d.name == "vnedu.vn" for d in snap.top_domains)
        assert any(d.name == "moet.gov.vn" for d in snap.top_domains)
        assert any("v3" in a.summary for a in snap.audit_logs)

        nt6_domains = load_emergency_domains()
        assert "vnedu.vn" in nt6_domains and "tongdai111.vn" in nt6_domains
        urls = {r.value for r in snap.emergency_resources if r.kind == "url"}
        assert "vnedu.vn" in urls and "moet.gov.vn" in urls
        client.close()
    finally:
        ipc.stop()
        store.close()
        # Ensure httpx module referenced cleanly
        assert httpx.__name__ == "httpx"
