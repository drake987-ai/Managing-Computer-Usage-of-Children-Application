"""F5-9: không có icon khay → agent tự dừng kiểm soát (không khóa, không đóng app, DNS chỉ chuyển
tiếp, không đếm giờ), ghi log + heartbeat `no_tray`; icon hiện lại → kiểm soát tiếp."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from service.runtime import NO_TRAY, TrayWatch
from storage import AgentStore
from tests.unit.test_agent_runtime import Rig


class Beat:
    """Tray heartbeat age driven by the rig's monotonic clock."""

    def __init__(self, rig: Rig) -> None:
        self.rig = rig
        self.last: float | None = None

    def beat(self) -> None:
        self.last = self.rig.clocks.mono

    def age(self) -> float | None:
        return None if self.last is None else self.rig.clocks.mono - self.last


@pytest.fixture
def store(tmp_path: Path) -> Iterator[AgentStore]:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


def _rig(store: AgentStore) -> tuple[Rig, Beat, list[bool]]:
    rig = Rig(store)
    beat = Beat(rig)
    dns_flags: list[bool] = []
    rig.runtime.tray_watch = TrayWatch(beat.age, monotonic=lambda: rig.clocks.mono)
    rig.runtime.dns.set_enforcing = dns_flags.append  # type: ignore[attr-defined]
    return rig, beat, dns_flags


def test_tray_missing_stops_control_and_counting(store: AgentStore, caplog: Any) -> None:
    """F5-9: phiên mở khóa > 2 phút mà tray không báo → dừng: không khóa dù hết giờ, không đếm."""
    rig, _beat, dns = _rig(store)
    rig.run(119)  # startup grace: still enforcing and counting
    assert rig.runtime.state != NO_TRAY and not rig.runtime.suspended
    used = store.usage("2026-12-17")["daily"]
    rig.run(400)  # 3' quota would have locked by now
    assert rig.runtime.suspended and rig.runtime.state == NO_TRAY
    assert rig.locker.calls == 0 and not rig.activity.locked
    assert store.usage("2026-12-17")["daily"] == pytest.approx(used, abs=1)
    assert rig.runtime.decision is None
    assert dns == [False]
    assert "F5-9" in caplog.text


def test_tray_back_resumes_control(store: AgentStore) -> None:
    """F5-9: tray báo lại → tiếp tục đếm giờ và khóa khi hết hạn mức."""
    rig, beat, dns = _rig(store)
    rig.run(200)
    assert rig.runtime.suspended
    for _ in range(300):
        beat.beat()
        rig.run(1)
    assert not rig.runtime.suspended and dns == [False, True]
    assert rig.locker.calls == 1 and rig.activity.locked


def test_tray_alive_keeps_control(store: AgentStore) -> None:
    """NT1: tray báo đều → kiểm soát bình thường (3 phút → khóa)."""
    rig, beat, dns = _rig(store)
    for _ in range(245):
        beat.beat()
        rig.run(1)
    assert not rig.runtime.suspended and dns == []
    assert rig.locker.calls == 1


def test_locked_session_needs_no_tray(store: AgentStore) -> None:
    """F5-9: màn hình khóa Windows / chưa ai đăng nhập → không cần tray, không coi là mất icon."""
    rig, _beat, _dns = _rig(store)
    rig.activity.locked = True
    rig.run(600)
    assert not rig.runtime.suspended
    rig.activity.locked = False
    rig.run(60)  # grace restarts at unlock (time for the tray to start after logon)
    assert not rig.runtime.suspended


def test_watch_rules() -> None:
    """F5-9: ân hạn khởi động 120 s, mất nhịp > 30 s là mất icon."""
    now = [0.0]
    age: list[float | None] = [None]
    w = TrayWatch(lambda: age[0], monotonic=lambda: now[0])
    assert not w.missing(False)
    now[0] = 121
    assert w.missing(False)
    age[0] = 5
    assert not w.missing(False)
    age[0] = 31
    assert w.missing(False)
    assert not w.missing(True)
