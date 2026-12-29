"""Agent timekeeper: monotonic clock anchored to server time, clock-change detection (M6, F1-5)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from engine.timekeeper import Timekeeper, day_key, get_zone, local_datetime
from storage import AgentStore, TimeAnchor

TZ = "Asia/Ho_Chi_Minh"
# 2026-12-17 10:00 in Vietnam (UTC+7).
T0 = datetime(2026, 12, 17, 3, 0, tzinfo=UTC).timestamp()
HOUR = 3600.0


class FakeClocks:
    """System clock (`wall`, the child may change it) + monotonic clock (`mono`, cannot)."""

    def __init__(self, wall: float = T0, mono: float = 1000.0) -> None:
        self.wall_t, self.mono_t = wall, mono

    def wall(self) -> float:
        return self.wall_t

    def mono(self) -> float:
        return self.mono_t

    def advance(self, sec: float) -> None:
        self.wall_t += sec
        self.mono_t += sec

    def set_clock(self, delta: float) -> None:
        """The child turns the Windows clock by `delta` seconds."""
        self.wall_t += delta

    def reboot(self, downtime: float = 0.0, uptime: float = 30.0) -> None:
        self.wall_t += downtime + uptime
        self.mono_t = uptime


@pytest.fixture
def store(tmp_path: Path) -> AgentStore:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


def make(store: AgentStore | None, clocks: FakeClocks, **kw: float) -> Timekeeper:
    return Timekeeper(store, monotonic=clocks.mono, wall=clocks.wall, **kw)


def synced(store: AgentStore, clocks: FakeClocks, server_time: float = T0) -> Timekeeper:
    tk = make(store, clocks)
    tk.on_server_time(server_time)
    return tk


# -- trusted time ----------------------------------------------------------------------------


def test_time_follows_monotonic_not_system_clock(store: AgentStore) -> None:
    """M6: sau khi neo giờ server, giờ tin cậy chạy theo monotonic, bỏ qua giờ hệ thống."""
    c = FakeClocks()
    tk = synced(store, c)
    c.advance(600)
    c.set_clock(+5 * HOUR)
    assert tk.now() == pytest.approx(T0 + 600)


def test_server_time_wins_over_wrong_pc_clock(store: AgentStore) -> None:
    """M6: đồng hồ máy sai 1 giờ (nhưng đứng yên) → giờ tin cậy vẫn là giờ server."""
    c = FakeClocks(wall=T0 + HOUR)
    tk = synced(store, c, server_time=T0)
    assert tk.now() == pytest.approx(T0)
    assert tk.clock_offset() == pytest.approx(HOUR)
    assert tk.synced is True
    assert tk.tamper_report() == ({"detected": False, "delta_sec": 0}, 0)


def test_reanchor_returns_correction_and_persists_anchor(store: AgentStore) -> None:
    """M6: mỗi heartbeat neo lại theo server; trả về độ hiệu chỉnh và lưu neo vào SQLite."""
    c = FakeClocks()
    tk = synced(store, c)
    c.advance(60)
    correction = tk.on_server_time(T0 + 60.5)
    assert correction == pytest.approx(0.5)
    assert tk.now() == pytest.approx(T0 + 60.5)
    anchor = store.time_anchor()
    assert anchor == TimeAnchor(pytest.approx(T0 + 60.5), c.mono_t, c.wall_t)


def test_now_never_goes_backwards_between_server_syncs() -> None:
    """M6: giờ tin cậy không bao giờ lùi trong một tiến trình (trừ khi server hiệu chỉnh)."""
    c = FakeClocks()
    tk = make(None, c)
    first = tk.now()
    c.mono_t -= 5  # a misbehaving monotonic source must not move trusted time back
    assert tk.now() >= first


def test_server_correction_may_move_time_back(store: AgentStore) -> None:
    """M6: server là nguồn chuẩn — nếu ước lượng chạy nhanh, neo lại kéo giờ về đúng."""
    c = FakeClocks()
    tk = synced(store, c)
    c.advance(120)
    tk.on_server_time(T0 + 100)
    assert tk.now() == pytest.approx(T0 + 100)


def test_rejects_bad_server_time(store: AgentStore) -> None:
    """M6: giờ server sai kiểu hoặc âm bị từ chối."""
    tk = synced(store, FakeClocks())
    with pytest.raises(TypeError):
        tk.on_server_time(True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tk.on_server_time(-1)


# -- clock jumps while running (F1-5) ---------------------------------------------------------


def test_turning_clock_back_3h_is_detected_and_does_not_add_quota(store: AgentStore) -> None:
    """F1-5: lùi đồng hồ 3 giờ — quota không tăng, sự kiện bị ghi nhận (cờ clock_tamper)."""
    c = FakeClocks()
    tk = synced(store, c)
    c.advance(2 * HOUR)
    today = tk.day_key(TZ)
    store.add_usage(today, "daily", 2 * HOUR)
    before = tk.now()

    c.set_clock(-3 * HOUR)
    c.advance(1)
    jump = tk.tick()

    assert jump is not None and jump.source == "running"
    assert jump.delta_sec == pytest.approx(-3 * HOUR)
    assert tk.now() == pytest.approx(before + 1)
    assert tk.day_key(TZ) == today
    assert store.usage(today)["daily"] == pytest.approx(2 * HOUR)  # used time is not reset
    report, count = tk.tamper_report()
    assert report == {"detected": True, "delta_sec": pytest.approx(-3 * HOUR)}
    assert count == 1


def test_jumping_to_tomorrow_does_not_start_a_new_day(store: AgentStore) -> None:
    """F1-5: đẩy đồng hồ sang ngày mai không mở ra quota ngày mới."""
    c = FakeClocks()
    tk = synced(store, c)
    today = tk.day_key(TZ)
    c.set_clock(+24 * HOUR)
    c.advance(1)
    assert tk.tick() is not None
    assert tk.day_key(TZ) == today


def test_small_drift_is_not_tamper(store: AgentStore) -> None:
    """M6: lệch nhỏ (đồng bộ NTP vài giây) không bị coi là chỉnh đồng hồ."""
    c = FakeClocks()
    tk = synced(store, c)
    for _ in range(10):
        c.advance(1)
        c.set_clock(2.5)
        assert tk.tick() is None
    assert tk.tamper_report()[0]["detected"] is False


def test_threshold_is_configurable(store: AgentStore) -> None:
    """M6: ngưỡng cảnh báo cấu hình được (mặc định 120 s)."""
    c = FakeClocks()
    strict = make(store, c, jump_threshold_sec=30)
    lax = make(None, c)
    c.set_clock(60)
    assert strict.tick() is not None
    assert lax.tick() is None
    with pytest.raises(ValueError):
        make(None, c, jump_threshold_sec=0)


def test_tamper_report_cleared_only_for_sent_jumps(store: AgentStore) -> None:
    """M6/D-005: báo cáo chỉ bị xóa sau khi heartbeat tới server; cú nhảy mới vẫn được giữ."""
    c = FakeClocks()
    tk = synced(store, c)
    c.set_clock(-3 * HOUR)
    tk.tick()
    report, count = tk.tamper_report()
    c.set_clock(+400)  # happens while the heartbeat is in flight
    tk.tick()
    tk.clear_tamper(count)
    report, count = tk.tamper_report()
    assert report == {"detected": True, "delta_sec": pytest.approx(400)}
    assert count == 1
    tk.clear_tamper(count)
    assert tk.tamper_report() == ({"detected": False, "delta_sec": 0}, 0)


# -- restart / reboot bridge ------------------------------------------------------------------


def test_restart_bridges_with_server_offset(store: AgentStore) -> None:
    """M6: khởi động lại (monotonic về 0) → nối giờ bằng độ lệch đã biết so với server."""
    c = FakeClocks(wall=T0 + HOUR)  # PC clock is 1 h fast, steadily
    synced(store, c, server_time=T0)
    c.reboot(downtime=10 * 60)
    tk = make(store, c)
    assert tk.now() == pytest.approx(T0 + 10 * 60 + 30)
    assert tk.synced is False
    assert tk.tamper_report()[0]["detected"] is False


def test_clock_turned_back_while_stopped_is_caught(store: AgentStore) -> None:
    """F1-5: tắt máy, lùi đồng hồ 3 giờ, bật lại → bị ghi nhận, ngày/quota không quay lại."""
    c = FakeClocks()
    tk = synced(store, c)
    c.advance(5 * HOUR)  # 15:00 local
    tk.checkpoint()
    last_trusted = tk.now()

    c.reboot(downtime=60)
    c.set_clock(-3 * HOUR)
    tk2 = make(store, c)

    assert tk2.now() >= last_trusted
    report, _ = tk2.tamper_report()
    assert report["detected"] is True and report["delta_sec"] < -2 * HOUR
    assert tk2.pending_jumps()[0].source == "restart"
    # Next restart with the same (wrong) clock: consistent bridge, not reported again.
    c.reboot(downtime=0)
    tk3 = make(store, c)
    assert tk3.tamper_report()[0]["detected"] is False
    assert tk3.now() >= last_trusted


def test_clock_turned_back_to_yesterday_while_offline(store: AgentStore) -> None:
    """F1-5/P-4: offline nhiều giờ có checkpoint → lùi về hôm qua lúc tắt máy vẫn bị chặn."""
    c = FakeClocks()
    tk = synced(store, c)
    for _ in range(6):  # 6 h offline, checkpoint every hour (the service does it every minute)
        c.advance(HOUR)
        tk.checkpoint()
    today = tk.day_key(TZ)
    c.reboot(downtime=60)
    c.set_clock(-24 * HOUR)
    tk2 = make(store, c)
    assert tk2.day_key(TZ) == today
    assert tk2.tamper_report()[0]["detected"] is True


def test_same_boot_service_restart_uses_monotonic_lower_bound(store: AgentStore) -> None:
    """M6: service khởi động lại cùng phiên boot → cận dưới = neo + monotonic đã trôi."""
    c = FakeClocks()
    synced(store, c)
    c.advance(HOUR)
    c.set_clock(-2 * HOUR)  # changed while the service was stopped
    tk = make(store, c)
    assert tk.now() == pytest.approx(T0 + HOUR)
    assert tk.tamper_report()[0]["detected"] is True


def test_never_synced_uses_clock_then_ignores_changes() -> None:
    """M6: chưa từng neo (trước khi ghép đôi) → lấy giờ hệ thống lúc khởi động, sau đó theo mono."""
    c = FakeClocks()
    tk = make(None, c)
    c.advance(10)
    c.set_clock(-HOUR)
    assert tk.now() == pytest.approx(T0 + 10)


# -- day key / timezone -----------------------------------------------------------------------


def test_day_key_uses_policy_timezone_at_midnight() -> None:
    """M6: day_key theo múi giờ của policy (Asia/Ho_Chi_Minh), biên 00:00 địa phương."""
    before = datetime(2026, 12, 17, 16, 59, 59, tzinfo=UTC).timestamp()
    assert day_key(before, TZ) == "2026-12-17"
    assert day_key(before + 1, TZ) == "2026-12-18"
    assert day_key(before + 1, "UTC") == "2026-12-17"
    assert local_datetime(before + 1, TZ).utcoffset() == timedelta(hours=7)


def test_unknown_timezone_falls_back_to_vietnam() -> None:
    """M6: tên múi giờ lạ trong policy không làm agent dừng — dùng UTC+7."""
    zone = get_zone("Mars/Olympus_Mons")
    assert datetime(2026, 1, 1, tzinfo=UTC).astimezone(zone).utcoffset() == timedelta(hours=7)
    assert get_zone(None) is get_zone(TZ)
