"""Real usage time: idle > 5 min and locked sessions are not counted (F1-3)."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

import pytest

from engine.timekeeper import get_zone
from engine.usage import ACTIVE, IDLE, LOCKED, UsageMeter, classify, split_by_day
from storage import AgentStore
from winapi.activity import ActivitySample
from winapi.fakes import FakeActivity

TZ = "Asia/Ho_Chi_Minh"
T0 = datetime(2026, 12, 17, 10, tzinfo=get_zone(TZ)).timestamp()
DAY = "2026-12-17"


@pytest.fixture
def store(tmp_path: Path) -> AgentStore:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


def drive(meter: UsageMeter, probe: FakeActivity, start: float, seconds: int, **kw) -> float:
    """1 s ticks; returns the last tick time."""
    t = start
    for i in range(seconds + 1):
        t = start + i
        meter.tick(t, probe.sample(), tz=TZ, **kw)
    return t


def test_one_hour_of_active_use_counts_one_hour(store: AgentStore) -> None:
    """F1-3: 1 giờ dùng liên tục → bộ đếm 3600 s (sai số ≤ ±30 s/giờ)."""
    meter, probe = UsageMeter(store), FakeActivity(idle_sec=2)
    drive(meter, probe, T0, 3600)
    assert store.usage(DAY)["daily"] == pytest.approx(3600, abs=30)


def test_locked_session_is_not_counted(store: AgentStore) -> None:
    """F1-3: máy khóa (Win+L) → không tính giờ."""
    meter, probe = UsageMeter(store), FakeActivity()
    t = drive(meter, probe, T0, 600)
    probe.locked = True
    t = drive(meter, probe, t + 1, 1200)
    probe.locked = False
    drive(meter, probe, t + 1, 600)
    assert store.usage(DAY)["daily"] == pytest.approx(1200, abs=2)


def test_idle_over_5_minutes_stops_counting(store: AgentStore) -> None:
    """F1-3: không thao tác > 5 phút → ngừng tính; 5 phút đầu (đọc bài) vẫn tính."""
    meter, probe = UsageMeter(store), FakeActivity()
    start = T0
    for i in range(20 * 60 + 1):  # 20 min with no input at all
        probe.idle_sec = float(i)
        meter.tick(start + i, probe.sample(), tz=TZ)
    assert store.usage(DAY)["daily"] == pytest.approx(300, abs=2)
    tick = meter.tick(start + 20 * 60 + 1, ActivitySample(1201, False), tz=TZ)
    assert tick.state == IDLE and tick.counted_sec == 0


def test_activity_resumes_counting_after_idle(store: AgentStore) -> None:
    """F1-3: có thao tác lại → tính tiếp ngay."""
    meter = UsageMeter(store)
    meter.tick(T0, ActivitySample(900, False), tz=TZ)
    meter.tick(T0 + 1, ActivitySample(901, False), tz=TZ)
    tick = meter.tick(T0 + 2, ActivitySample(0.5, False), tz=TZ)
    assert tick.state == ACTIVE and tick.counted_sec == pytest.approx(1)


def test_unknown_idle_counts_as_use(store: AgentStore) -> None:
    """F1-3: không đọc được thời gian rảnh → vẫn tính (không cho giờ miễn phí)."""
    meter = UsageMeter(store)
    meter.tick(T0, ActivitySample(None, False), tz=TZ)
    assert meter.tick(T0 + 1, ActivitySample(None, False), tz=TZ).counted_sec == 1


def test_group_time_also_counts_toward_daily(store: AgentStore) -> None:
    """F1-6, D-017: thời gian của nhóm app được cộng cả vào bộ đếm nhóm và bộ đếm ngày."""
    meter, probe = UsageMeter(store), FakeActivity()
    t = drive(meter, probe, T0, 120, group="games")
    drive(meter, probe, t + 1, 60)
    usage = store.usage(DAY)
    assert usage["games"] == pytest.approx(120, abs=1)
    assert usage["daily"] == pytest.approx(181, abs=1)


def test_interval_across_midnight_is_split(store: AgentStore) -> None:
    """F1-3, M6: khoảng đếm qua 00:00 được chia cho hai ngày theo múi giờ policy."""
    midnight = datetime(2026, 12, 18, tzinfo=get_zone(TZ)).timestamp()
    meter = UsageMeter(store)
    meter.tick(midnight - 4, ActivitySample(0, False), tz=TZ)
    meter.tick(midnight + 6, ActivitySample(0, False), tz=TZ)
    assert store.usage("2026-12-17")["daily"] == pytest.approx(4)
    assert store.usage("2026-12-18")["daily"] == pytest.approx(6)
    assert split_by_day(midnight - 1, midnight + 1, TZ) == [
        ("2026-12-17", 1.0),
        ("2026-12-18", 1.0),
    ]


def test_long_gap_between_ticks_is_capped(store: AgentStore) -> None:
    """F1-3: ngủ/hibernate hoặc service bị treo → chỉ tính tối đa max_gap_sec."""
    meter = UsageMeter(store, max_gap_sec=15)
    meter.tick(T0, ActivitySample(0, False), tz=TZ)
    assert meter.tick(T0 + 3 * 3600, ActivitySample(0, False), tz=TZ).counted_sec == 15
    assert meter.tick(T0 + 3 * 3600, ActivitySample(0, False), tz=TZ).counted_sec == 0


def test_classify_states() -> None:
    """F1-3/P-2: trạng thái heartbeat active|idle|locked."""
    assert classify(ActivitySample(10, False)) == ACTIVE
    assert classify(ActivitySample(301, False)) == IDLE
    assert classify(ActivitySample(300, False)) == ACTIVE
    assert classify(ActivitySample(0, True)) == LOCKED
    assert classify(ActivitySample(None, False)) == ACTIVE


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows API")
def test_windows_probe_reads_real_session() -> None:
    """F1-3: đọc WTS + GetLastInputInfo thật (không cần admin) trả giá trị hợp lệ."""
    from winapi.activity import (
        WindowsActivityProbe,
        console_session_id,
        current_session_id,
        last_input_idle_sec,
        session_info,
    )

    sid = console_session_id()
    assert sid is not None
    info = session_info(sid)
    assert info.session_id == sid
    assert current_session_id() >= 0
    assert last_input_idle_sec() >= 0
    sample = WindowsActivityProbe().sample()
    assert isinstance(sample.locked, bool)
    assert sample.idle_sec is None or sample.idle_sec >= 0


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows API")
def test_windows_probe_uses_idle_source_outside_console_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F1-3: service ở session 0 lấy thời gian rảnh từ nguồn ngoài (tray), không từ WTS."""
    from winapi import activity

    sid = activity.console_session_id()
    monkeypatch.setattr(activity, "current_session_id", lambda: 0)
    monkeypatch.setattr(activity, "session_info", lambda s: activity.SessionInfo(s, True, False))
    assert activity.WindowsActivityProbe(lambda: 42.0).sample() == ActivitySample(42.0, False)
    assert activity.WindowsActivityProbe().sample() == ActivitySample(None, False)
    monkeypatch.setattr(activity, "session_info", lambda s: activity.SessionInfo(s, True, True))
    assert activity.WindowsActivityProbe(lambda: 1.0).sample() == ActivitySample(None, True)
    assert sid is not None


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows API")
def test_foreground_app_name_is_only_a_file_name() -> None:
    """F1-6/NT2: tray chỉ lấy tên tệp của ứng dụng phía trước (không tiêu đề, không đường dẫn)."""
    from winapi.activity import foreground_app_name

    name = foreground_app_name()
    assert name is None or ("\\" not in name and "/" not in name and name == name.lower())
