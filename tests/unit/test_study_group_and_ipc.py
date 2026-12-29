"""Unit tests for the study group (D-017) and real Tray IPC data wiring (3A)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from app.core.policy_schema import PolicyBody
from app.services.policy import default_policy_body
from engine.decision import DAILY_QUOTA, evaluate
from engine.quota import DAILY_BUCKET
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
            "match": [{"name": "winword.exe"}],
        },
        {
            "id": "games",
            "budget_min": 45,
            "match": [{"name": "game.exe"}],
        },
    ]
    return body


def test_old_policy_with_exempt_flag_is_read_without_it() -> None:
    """F1-1, F4-3: chính sách cũ còn cờ `exempt_from_daily` vẫn đọc được, nhưng cờ bị bỏ."""
    old = default_policy_body().to_wire()
    old["app_groups"][0]["exempt_from_daily"] = True
    wire = PolicyBody.model_validate(old).to_wire()
    assert all("exempt_from_daily" not in g for g in wire["app_groups"])
    assert all("exempt_from_daily" not in g for g in default_policy_body().to_wire()["app_groups"])


def test_study_time_counts_toward_the_daily_quota(tmp_path: Path) -> None:
    """F1-1, F1-6, D-017: giờ học và giờ chơi có bộ đếm riêng, cả hai đều cộng vào giờ ngày."""
    store = AgentStore(tmp_path / "agent.db")
    meter = UsageMeter(store)
    t0 = datetime(2026, 12, 16, 10, 0, tzinfo=VN).timestamp()
    meter.tick(t0, _Sample(), group="study")
    meter.tick(t0 + 10, _Sample(), group="study")
    meter.tick(t0 + 20, _Sample(), group="games")
    assert store.usage("2026-12-16") == {"study": 10.0, "games": 10.0, DAILY_BUCKET: 20.0}
    store.close()


def test_daily_quota_locks_even_in_a_study_app() -> None:
    """F1-1, D-017: hết hạn mức ngày → khóa cả khi đang mở app học tập, kể cả khi agent còn giữ
    chính sách cũ có cờ miễn."""
    body = _policy_body()
    body["app_groups"][0]["exempt_from_daily"] = True  # signed before the rule was fixed
    now = datetime(2026, 12, 16, 10, 0, tzinfo=VN).timestamp()  # Wednesday, open slot
    usage = {DAILY_BUCKET: 5400.0, "study": 5400.0}  # 90 min, all of it study
    decision, _ = evaluate(body, "Mẹ Lan", now, usage, foreground_group="study")
    assert decision.lock is True
    assert decision.lock_reason is not None and decision.lock_reason.code == DAILY_QUOTA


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

        # Study rest reminder triggered (>= 45 min)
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
