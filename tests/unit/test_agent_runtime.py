"""D-1/M5: vòng lặp service nối engine với enforcer — quota 3 phút khóa đúng hạn, lệnh của PH,
giữ trạng thái qua khởi động lại, đổi luật nóng."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from enforcer.apps import AppBlockNotice, AppController
from enforcer.lock import LockController, LockNotice
from engine.decision import LimitWarning
from engine.policy_model import SignedPolicy
from engine.timekeeper import Timekeeper, get_zone
from service.runtime import AgentRuntime, CommandNotice
from storage import AgentStore
from winapi.fakes import FakeActivity, FakeLocker, FakeProcesses

TZ = "Asia/Ho_Chi_Minh"
T0 = datetime(2026, 12, 17, 10, tzinfo=get_zone(TZ)).timestamp()  # Thursday 10:00


def make_policy(version: int = 1, **over: Any) -> SignedPolicy:
    body: dict[str, Any] = {
        "timezone": TZ,
        "quota": {"weekday_min": 3, "weekend_min": 3},
        "schedule": ["1" * 48] * 7,
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "apps": {"block": [], "allow": []},
        "app_groups": [],
        "offline": {"max_days": 7, "on_expire": "keep_last_signed"},
        "paused_until": None,
    }
    body.update(over)
    return SignedPolicy(40 + version, version, 1, "Mẹ Lan", body, json.dumps(body), "sig")


class Clocks:
    def __init__(self) -> None:
        self.mono, self.wall = 1000.0, T0

    def advance(self, sec: float) -> None:
        self.mono += sec
        self.wall += sec


class Policies:
    def __init__(self, policy: SignedPolicy | None) -> None:
        self.current = policy


class Rig:
    def __init__(self, store: AgentStore, policy: SignedPolicy | None = None) -> None:
        self.clocks = Clocks()
        self.store = store
        self.policies = Policies(policy or make_policy())
        self.activity = FakeActivity(idle_sec=0.0)
        self.locker = FakeLocker(self.activity)
        self.procs = FakeProcesses()
        self.notices: list[Any] = []
        self.dns_updates: list[int] = []
        self.refreshed = 0
        self.runtime = self.build()

    def build(self) -> AgentRuntime:
        c = self.clocks
        keeper = Timekeeper(self.store, monotonic=lambda: c.mono, wall=lambda: c.wall)
        events = self.store.enqueue_event
        rig = self

        class Dns:
            def update_from_policy(self, body: Any, set_by: str, policy_id: int) -> None:
                rig.dns_updates.append(policy_id)

        def refresh() -> None:
            rig.refreshed += 1

        return AgentRuntime(
            self.store,
            keeper,
            self.policies,
            self.activity,
            apps=AppController(
                self.procs, events=events, notices=self.notices.append, clock=lambda: c.wall
            ),
            lock=LockController(
                self.locker, events=events, notices=self.notices.append, clock=lambda: c.wall
            ),
            dns=Dns(),
            notices=self.notices.append,
            refresh_policy=refresh,
            monotonic=lambda: c.mono,
        )

    def run(self, seconds: int) -> None:
        for _ in range(seconds):
            self.runtime.tick()
            self.clocks.advance(1)

    def event_types(self) -> list[str]:
        return [e["type"] for e in self.store.pending_events(10_000)]


@pytest.fixture
def store(tmp_path: Path) -> Iterator[AgentStore]:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


def test_three_minute_quota_locks_on_time_with_warning_and_explanation(store: AgentStore) -> None:
    """F1-1: quota 3 phút → cảnh báo 1 phút, ân hạn 60 s, rồi màn hình khóa Windows; tray giải thích
    lý do + người đặt (NT4); event quota_warning + locked."""
    rig = Rig(store)
    rig.run(180)
    assert rig.locker.calls == 0
    rig.run(61)
    assert rig.locker.calls == 1 and rig.activity.locked
    lock_notices = [n for n in rig.notices if isinstance(n, LockNotice)]
    assert lock_notices and lock_notices[0].set_by == "Mẹ Lan"
    assert any(isinstance(n, LimitWarning) for n in rig.notices)
    assert {"quota_warning", "locked"} <= set(rig.event_types())
    assert 240 <= store.usage("2026-12-17")["daily"] <= 242  # grace counts, locked time not


def test_add_minutes_gives_time_back_and_survives_restart(store: AgentStore) -> None:
    """D-016/F4-2: PH cho thêm 15 phút khi đã khóa → hết khóa; khởi động lại service vẫn còn."""
    rig = Rig(store)
    rig.run(250)
    assert rig.runtime.decision is not None and rig.runtime.decision.lock
    rig.runtime.on_command(
        {"id": 1, "type": "add_minutes", "args": {"minutes": 15, "set_by": "Mẹ"}}
    )
    rig.runtime.on_command({"id": 2, "type": "add_minutes", "args": {"minutes": 9999}})  # ignored
    rig.run(2)
    assert not rig.runtime.decision.lock
    rig.runtime = rig.build()  # service restart, same store
    rig.run(1)
    assert not rig.runtime.decision.lock
    assert store.agent_state().bonus_sec == 15 * 60


def test_parent_lock_now_and_unlock_survive_restart(store: AgentStore) -> None:
    """F4-2 + NT4: khóa ngay từ dashboard → khóa ≤ 5 s, cửa sổ nêu tên PH + lý do; khởi động lại
    service không gỡ được khóa; lệnh unlock mở lại."""
    rig = Rig(store, make_policy(quota={"weekday_min": 90, "weekend_min": 90}))
    rig.runtime.on_command(
        {"id": 3, "type": "lock_now", "args": {"set_by": "Bố Minh", "reason": "Đi ăn cơm nào!"}}
    )
    rig.run(1)
    assert rig.activity.locked
    notice = next(n for n in rig.notices if isinstance(n, LockNotice))
    assert (notice.set_by, notice.message) == ("Bố Minh", "Đi ăn cơm nào!")
    rig.runtime = rig.build()
    rig.activity.locked = False
    rig.run(5)
    assert rig.activity.locked and rig.locker.calls == 2
    rig.runtime.on_command({"id": 4, "type": "unlock", "args": {"set_by": "Bố Minh"}})
    rig.activity.locked = False
    rig.run(5)
    assert rig.locker.calls == 2 and not rig.runtime.decision.lock


def test_policy_change_is_applied_to_enforcers_once(store: AgentStore, tmp_path: Path) -> None:
    """F4-3: luật mới (version tăng) → app controller + DNS proxy nhận luật mới, một lần."""
    rig = Rig(store)
    game = tmp_path / "game.exe"
    game.write_bytes(b"g")
    proc = rig.procs.start("game.exe", str(game))
    rig.run(3)
    assert rig.dns_updates == [41] and rig.procs.killed == []
    rig.policies.current = make_policy(2, apps={"block": [{"name": "game.exe"}], "allow": []})
    rig.run(3)
    assert rig.dns_updates == [41, 42]
    assert rig.procs.killed == [proc.pid]
    assert any(isinstance(n, AppBlockNotice) and n.set_by == "Mẹ Lan" for n in rig.notices)


def test_commands_purge_refresh_and_answer(store: AgentStore) -> None:
    """F3-4/P-3/NT3: purge_data xóa hàng đợi; policy_updated tải luật; request_answered → tray."""
    rig = Rig(store)
    rig.run(3)
    store.enqueue_event(
        {
            "idempotency_key": "0" * 8 + "-0000-4000-8000-" + "0" * 12,
            "ts": T0,
            "type": "app_start",
            "subject": "paint.exe",
            "duration_sec": 0,
            "policy_id": 41,
        }
    )
    rig.runtime.on_command({"id": 5, "type": "purge_data", "args": {}})
    assert store.pending_count() == 0
    assert store.usage("2026-12-17")["daily"] > 0  # today's counter kept (D-022)
    rig.runtime.on_command({"id": 6, "type": "policy_updated", "args": {}})
    assert rig.refreshed == 1
    rig.runtime.on_command({"id": 7, "type": "request_answered", "args": {"status": "approved"}})
    assert CommandNotice("request_answered", {"status": "approved"}) in rig.notices


def test_no_policy_means_nothing_enforced(store: AgentStore) -> None:
    """P-1: chưa ghép đôi / chưa có luật → không khóa, không đóng app."""
    rig = Rig(store)
    rig.policies.current = None
    rig.run(5)
    assert rig.runtime.decision is None and rig.locker.calls == 0


def test_failing_enforcer_does_not_stop_the_loop(store: AgentStore) -> None:
    """M5: một bước lỗi (vd quét app) không làm dừng khóa máy."""
    rig = Rig(store)

    class Broken:
        def list(self) -> list:
            raise RuntimeError("boom")

        def kill(self, pid: int, create_time: float) -> bool:
            return False

    assert rig.runtime.apps is not None
    rig.runtime.apps.processes = Broken()
    rig.run(242)
    assert rig.activity.locked


def test_local_unlock_and_pause_lift_controls(store: AgentStore) -> None:
    """F4-6: PH tạm nghỉ kiểm soát → không khóa dù hết quota."""
    rig = Rig(store, make_policy(paused_until="2026-12-17T05:00:00Z"))  # 12:00 local
    rig.run(250)
    assert rig.locker.calls == 0 and rig.runtime.decision.paused is not None


def test_slow_dns_check_does_not_stop_the_time_count(store: AgentStore) -> None:
    """F1-3/F1-2: kiểm tra DNS (powershell) kẹt lâu thì vẫn đếm đủ giờ và khóa đúng hạn;
    lần kiểm tra trước chưa xong thì không chạy chồng thêm."""
    rig = Rig(store)
    release = threading.Event()
    calls: list[int] = []

    class SlowGuard:
        def check(self) -> None:
            calls.append(1)
            release.wait(6)

    rig.runtime.dns_guard = SlowGuard()  # type: ignore[assignment]
    try:
        started = time.monotonic()
        rig.run(100)
        assert time.monotonic() - started < 15
        assert 99 <= store.usage("2026-12-17")["daily"] <= 100
        assert len(calls) == 1
    finally:
        release.set()
    checker = rig.runtime._dns_check
    assert checker is not None
    checker.join(5)
    rig.run(31)
    assert rig.runtime._dns_check is not None
    rig.runtime._dns_check.join(5)
    assert len(calls) >= 2
