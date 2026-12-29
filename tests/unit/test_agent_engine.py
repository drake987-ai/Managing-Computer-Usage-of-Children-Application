"""Agent decision engine: quota, schedule, warnings, grace, groups, pause (F1-1/2/4/6, F4-6)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

import pytest

from engine import quota as q
from engine import schedule as sch
from engine.decision import (
    DAILY_QUOTA,
    GROUP_BUDGET,
    MACHINE,
    PARENT_LOCK,
    PAUSED,
    SCHEDULE,
    Decision,
    EngineState,
    ParentLock,
    evaluate,
)
from engine.timekeeper import get_zone

TZ = "Asia/Ho_Chi_Minh"
SET_BY = "Mẹ Lan"
OPEN = "1" * 48


def at(y: int, mo: int, d: int, h: int, mi: int = 0, s: int = 0) -> float:
    return datetime(y, mo, d, h, mi, s, tzinfo=get_zone(TZ)).timestamp()


def local(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=get_zone(TZ))


THU = at(2026, 12, 17, 10)  # Thursday 10:00
SAT = at(2026, 12, 19, 10)  # Saturday 10:00


def make_body(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "timezone": TZ,
        "quota": {"weekday_min": 90, "weekend_min": 120},
        "schedule": [OPEN] * 7,
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "app_groups": [
            {"id": "games", "budget_min": 45, "match": [{"name": "minecraft.exe"}]},
            {"id": "study", "budget_min": None, "match": [{"sha256": "a" * 64}]},
        ],
        "offline": {"max_days": 7, "on_expire": "keep_last_signed"},
        "paused_until": None,
    }
    body.update(over)
    return body


def schedule_closed(day: int, *slots: int) -> list[str]:
    rows = [OPEN] * 7
    row = list(rows[day])
    for s in slots:
        row[s] = "0"
    rows[day] = "".join(row)
    return rows


def run(
    body: Mapping[str, Any],
    start: float,
    seconds: int,
    used: float = 0.0,
    *,
    stop_on_lock: bool = True,
    **kw: Any,
) -> tuple[list[tuple[int, Decision]], float]:
    """Simulate the 1 s service tick with a fake clock; usage counts while not locked."""
    state: EngineState | None = None
    trace = []
    for t in range(seconds):
        decision, state = evaluate(body, SET_BY, start + t, {"daily": used}, state, **kw)
        trace.append((t, decision))
        if decision.lock:
            if stop_on_lock:
                break
            continue
        used += 1
    return trace, used


def first_lock(trace: list[tuple[int, Decision]]) -> tuple[int, Decision]:
    return next((t, d) for t, d in trace if d.lock)


def warnings_of(trace: list[tuple[int, Decision]]) -> list[tuple[int, int]]:
    return [(t, w.minutes) for t, d in trace for w in d.warnings]


# -- daily quota (F1-1) + warnings/grace (F1-4) ---------------------------------------------


def test_quota_3_minutes_locks_on_time_with_warning_and_grace() -> None:
    """F1-1, F1-4: quota 3' → cảnh báo, hết 3' thì ân hạn 60 s rồi khóa đúng hạn."""
    trace, _ = run(make_body(quota={"weekday_min": 3, "weekend_min": 3}), THU, 400)
    t, decision = first_lock(trace)
    assert t == 180 + 60  # 3 minutes of use + 60 s grace to save work
    assert decision.lock_reason is not None
    assert decision.lock_reason.code == DAILY_QUOTA
    assert decision.lock_reason.set_by == SET_BY  # NT4: who set the rule
    assert "3 phút" in decision.lock_reason.message
    # 3 minutes left at start → only the 5-minute warning (not 10 and 5 together), then 1.
    assert warnings_of(trace) == [(0, 5), (120, 1)]
    grace_ticks = [t for t, d in trace if d.grace]
    assert grace_ticks[0] == 180 and grace_ticks[-1] == 239
    assert trace[200][1].grace[0].ends_at == THU + 240


def test_quota_without_grace_locks_exactly_at_limit() -> None:
    """F1-1: grace_sec = 0 → khóa đúng giây thứ 180."""
    body = make_body(quota={"weekday_min": 3, "weekend_min": 3}, grace_sec=0)
    t, _ = first_lock(run(body, THU, 400)[0])
    assert t == 180


def test_warnings_10_5_1_fire_once_each() -> None:
    """F1-4: cảnh báo trước 10, 5, 1 phút — mỗi mốc đúng một lần."""
    body = make_body(quota={"weekday_min": 15, "weekend_min": 15})
    trace, _ = run(body, THU, 16 * 60)
    assert warnings_of(trace) == [(300, 10), (600, 5), (840, 1)]
    assert all(w.reason.code == DAILY_QUOTA for _, d in trace for w in d.warnings)


def test_weekend_uses_weekend_quota() -> None:
    """F1-1: cuối tuần dùng weekend_min, ngày thường dùng weekday_min."""
    body = make_body(quota={"weekday_min": 2, "weekend_min": 4}, grace_sec=0)
    assert local(THU).weekday() == 3 and local(SAT).weekday() == 5
    assert first_lock(run(body, THU, 600)[0])[0] == 120
    assert first_lock(run(body, SAT, 600)[0])[0] == 240
    assert q.is_weekend(local(at(2026, 12, 20, 23, 59))) is True
    assert q.is_weekend(local(at(2026, 12, 21, 0, 0))) is False


def test_used_time_already_over_quota_locks_at_once() -> None:
    """F1-1: mở máy khi đã hết quota hôm nay → khóa ngay, không ân hạn."""
    decision, _ = evaluate(make_body(), SET_BY, THU, {"daily": 90 * 60})
    assert decision.lock is True and not decision.grace


def test_parent_bonus_unlocks_and_rearms_warnings() -> None:
    """F4-2, D-016: phụ huynh +15 phút → mở khóa, cảnh báo 10/5/1 được bật lại."""
    body = make_body(quota={"weekday_min": 1, "weekend_min": 1}, grace_sec=0)
    state = None
    used = 0.0
    for t in range(61):
        decision, state = evaluate(body, SET_BY, THU + t, {"daily": used}, state)
        used += 0 if decision.lock else 1
    assert decision.lock is True
    decision, state = evaluate(body, SET_BY, THU + 61, {"daily": used}, state, bonus_sec=15 * 60)
    assert decision.lock is False
    assert decision.remaining_sec == pytest.approx(15 * 60)
    seen = []
    for t in range(62, 62 + 15 * 60):
        decision, state = evaluate(body, SET_BY, THU + t, {"daily": used}, state, bonus_sec=900)
        seen += [w.minutes for w in decision.warnings]
        used += 1
    assert seen == [10, 5, 1]


def test_new_day_gives_new_quota_and_warnings() -> None:
    """F1-1: sang ngày mới (theo giờ tin cậy) → quota mới, trạng thái cảnh báo làm lại."""
    body = make_body()
    _, state = evaluate(body, SET_BY, at(2026, 12, 17, 22), {"daily": 85 * 60})
    assert state.warned
    decision, state = evaluate(body, SET_BY, at(2026, 12, 18, 9), {"daily": 0}, state)
    assert state.day_key == "2026-12-18" and not state.warned
    assert decision.lock is False


# -- weekly schedule 7×48 (F1-2) ------------------------------------------------------------


def test_slot_boundaries_2330_and_midnight_wrap() -> None:
    """F1-2: biên slot 23:30 và 00:00, vòng từ Chủ nhật sang thứ Hai."""
    rules = sch.normalize(schedule_closed(6, 47))  # Sunday 23:30–24:00 closed
    sun_2329 = local(at(2026, 12, 20, 23, 29, 59))
    sun_2330 = local(at(2026, 12, 20, 23, 30))
    mon_0000 = local(at(2026, 12, 21, 0, 0))
    assert sch.slot_of(sun_2330) == (6, 47) and sch.slot_of(mon_0000) == (0, 0)
    assert sch.is_allowed(rules, sun_2329) is True
    assert sch.is_allowed(rules, sun_2330) is False
    assert sch.is_allowed(rules, mon_0000) is True
    assert sch.seconds_until_closed(rules, sun_2329) == pytest.approx(1)
    assert sch.next_open(rules, sun_2330) == mon_0000


def test_closed_slots_spanning_midnight() -> None:
    """F1-2: giờ nghỉ 21:00 → 07:00 hôm sau; mở lại đúng 07:00."""
    rows = [("0" * 14) + ("1" * 28) + ("0" * 6)] * 7  # open 07:00–21:00 every day
    rules = sch.normalize(rows)
    thu_2059 = local(at(2026, 12, 17, 20, 59))
    assert sch.seconds_until_closed(rules, thu_2059) == pytest.approx(60)
    assert sch.next_open(rules, local(at(2026, 12, 17, 23, 0))) == local(at(2026, 12, 18, 7))
    assert sch.seconds_until_closed(rules, local(at(2026, 12, 18, 6, 59))) == 0
    assert sch.seconds_until_closed(sch.ALWAYS_OPEN, thu_2059) is None
    assert sch.next_open(("0" * 48,) * 7, thu_2059) is None


def test_login_outside_schedule_locks_immediately() -> None:
    """F1-2: ngoài khung giờ cho phép → khóa ngay ở tick đầu (≤ 5 s), kèm giờ mở lại."""
    body = make_body(schedule=schedule_closed(3, 20, 21))  # Thursday 10:00–11:00 closed
    decision, _ = evaluate(body, SET_BY, THU + 5 * 60, {"daily": 0})
    assert decision.lock is True
    reason = decision.lock_reason
    assert reason is not None and reason.code == SCHEDULE and reason.set_by == SET_BY
    assert "11:00" in reason.message
    assert reason.until == at(2026, 12, 17, 11)


def test_parent_changes_schedule_while_in_use_locks_within_5s() -> None:
    """F1-2: đang dùng, phụ huynh đổi lịch làm giờ hiện tại thành giờ nghỉ → khóa ≤ 5 s."""
    state = None
    used = 0.0
    for t in range(30):
        decision, state = evaluate(make_body(), SET_BY, THU + t, {"daily": used}, state)
        used += 1
    new_body = make_body(schedule=schedule_closed(3, 20))
    decision, state = evaluate(new_body, SET_BY, THU + 30, {"daily": used}, state)
    assert decision.lock is True and not decision.grace


def test_schedule_end_warns_then_grace_then_lock() -> None:
    """F1-2, F1-4: tới giờ nghỉ theo lịch → cảnh báo 10/5/1, ân hạn 60 s, rồi khóa."""
    body = make_body(schedule=schedule_closed(3, 21))  # closes Thursday 10:30
    trace, _ = run(body, at(2026, 12, 17, 10, 15), 20 * 60)
    assert warnings_of(trace) == [(300, 10), (600, 5), (840, 1)]
    assert {w.reason.code for _, d in trace for w in d.warnings} == {SCHEDULE}
    t, decision = first_lock(trace)
    assert t == 15 * 60 + 60
    assert decision.lock_reason is not None and "11:00" in decision.lock_reason.message


def test_machine_limit_is_the_sooner_of_schedule_and_quota() -> None:
    """F1-1, F1-2: thời gian còn lại = min(quota còn lại, tới giờ nghỉ)."""
    body = make_body(schedule=schedule_closed(3, 21))  # closes 10:30 → 30 min away
    decision, _ = evaluate(body, SET_BY, THU, {"daily": 80 * 60})  # 10 min of quota left
    assert decision.remaining_sec == pytest.approx(600)
    assert decision.remaining_reason is not None
    assert decision.remaining_reason.code == DAILY_QUOTA
    decision, _ = evaluate(body, SET_BY, THU, {"daily": 0})
    assert decision.remaining_sec == pytest.approx(1800)
    assert decision.remaining_reason is not None and decision.remaining_reason.code == SCHEDULE


def test_malformed_schedule_fails_closed() -> None:
    """F1-2: ma trận lịch hỏng → coi như đóng (không mặc định mở)."""
    assert sch.normalize(["1" * 48] * 6) == ("0" * 48,) * 7
    assert sch.normalize("1" * 48) == ("0" * 48,) * 7
    assert sch.normalize(["2" * 48] * 7) == ("0" * 48,) * 7


# -- app groups (F1-6, D-017) ---------------------------------------------------------------


def test_group_budget_blocks_only_that_group() -> None:
    """F1-6: nhóm trò chơi 45' là giới hạn phụ — hết thì chặn nhóm đó, máy vẫn dùng được."""
    body = make_body()
    state = None
    games = 44 * 60.0
    daily = 50 * 60.0
    warned, blocked_at = [], None
    for t in range(3 * 60):
        usage = {"daily": daily, "games": games}
        decision, state = evaluate(body, SET_BY, THU + t, usage, state, foreground_group="games")
        warned += [(t, w.key, w.minutes) for w in decision.warnings]
        if "games" in decision.blocked_groups:
            blocked_at = t
            break
        games += 1
        daily += 1
    assert warned == [(0, "games", 1)]
    assert blocked_at == 60 + 60  # 1 minute left + 60 s grace
    assert decision.lock is False
    reason = decision.blocked_groups["games"]
    assert reason.code == GROUP_BUDGET and reason.set_by == SET_BY and "45 phút" in reason.message


def test_group_counters_are_independent_and_study_is_unlimited() -> None:
    """F1-6, D-017: hai bộ đếm độc lập; nhóm học không giới hạn phụ nhưng vẫn tính quota ngày."""
    usage = {"daily": 90 * 60, "games": 10 * 60, "study": 80 * 60}
    decision, _ = evaluate(make_body(), SET_BY, THU, usage)
    assert set(decision.groups) == {"games"}  # study has no budget → no sub-limit
    assert decision.groups["games"].remaining_sec == pytest.approx(35 * 60)
    assert decision.lock is True  # daily quota counts all usage, study included (D-017)
    assert decision.lock_reason is not None and decision.lock_reason.code == DAILY_QUOTA


def test_group_warning_waits_until_the_app_is_in_use() -> None:
    """F1-4, F1-6: cảnh báo nhóm chỉ hiện khi đang mở app của nhóm đó (không mất cảnh báo)."""
    usage = {"daily": 0.0, "games": 42 * 60.0}
    body = make_body()
    d1, state = evaluate(body, SET_BY, THU, usage, foreground_group=None)
    assert d1.warnings == ()
    d2, state = evaluate(body, SET_BY, THU + 1, usage, state, foreground_group="games")
    assert [(w.key, w.minutes) for w in d2.warnings] == [("games", 5)]


def test_match_group_by_hash_then_name() -> None:
    """F1-6: nhận diện app theo SHA-256 (chống đổi tên) rồi theo tên file, không phân biệt hoa."""
    body = make_body()
    assert q.match_group(body, "Minecraft.EXE", None) == "games"
    assert q.match_group(body, "minecraft.exe", "A" * 64) == "study"
    assert q.match_group(body, "notepad.exe", None) is None
    assert q.match_group(body, None, None) is None


# -- parent pause (F4-6) & parent lock (F4-2) -----------------------------------------------


def test_parent_pause_turns_off_every_control_until_it_ends() -> None:
    """F4-6: tạm nghỉ của phụ huynh — không khóa (kể cả ngoài lịch, hết quota) tới khi hết hạn."""
    body = make_body(
        schedule=["0" * 48] * 7,
        paused_until="2026-12-17T05:00:00Z",  # 12:00 local
    )
    usage = {"daily": 500 * 60, "games": 500 * 60}
    decision, state = evaluate(body, SET_BY, THU, usage, foreground_group="games")
    assert decision.lock is False and not decision.blocked_groups and not decision.warnings
    assert decision.paused is not None and decision.paused.code == PAUSED
    assert decision.paused.set_by == SET_BY and "12:00" in decision.paused.message
    decision, _ = evaluate(body, SET_BY, at(2026, 12, 17, 12), usage, state)
    assert decision.lock is True and decision.paused is None


def test_parent_lock_is_immediate_and_names_the_parent() -> None:
    """F4-2, NT4: lệnh khóa của phụ huynh khóa ngay (thắng cả tạm nghỉ) và ghi rõ ai khóa."""
    body = make_body(paused_until="2026-12-17T05:00:00Z")
    lock = ParentLock(set_by="Bố Minh", reason="Đến giờ ăn cơm rồi")
    decision, state = evaluate(body, SET_BY, THU, {"daily": 0}, parent_lock=lock)
    assert decision.lock is True
    assert decision.lock_reason is not None
    assert decision.lock_reason.code == PARENT_LOCK
    assert decision.lock_reason.set_by == "Bố Minh"
    assert decision.lock_reason.message == "Đến giờ ăn cơm rồi"
    decision, _ = evaluate(body, SET_BY, THU, {"daily": 0}, state, parent_lock=ParentLock("Bố"))
    assert decision.lock_reason is not None and decision.lock_reason.message


def test_every_lock_and_warning_explains_itself() -> None:
    """NT4: mọi khóa/chặn/cảnh báo đều có lý do (tiếng Việt) và người đặt luật."""
    body = make_body(quota={"weekday_min": 2, "weekend_min": 2})
    trace, _ = run(body, THU, 300)
    reasons = [w.reason for _, d in trace for w in d.warnings]
    reasons += [g.reason for _, d in trace for g in d.grace]
    reasons += [d.lock_reason for _, d in trace if d.lock_reason]
    assert reasons
    for r in reasons:
        assert r.message and r.set_by == SET_BY and r.subject


def test_engine_state_key_for_machine_limit() -> None:
    """F1-4: ân hạn được nhớ trong EngineState (hàm thuần, không trạng thái ẩn)."""
    body = make_body(quota={"weekday_min": 1, "weekend_min": 1})
    _, state = evaluate(body, SET_BY, THU, {"daily": 59})
    assert MACHINE in state.final_minute
    decision, state = evaluate(body, SET_BY, THU + 1, {"daily": 60}, state)
    assert state.grace_since == {MACHINE: THU + 1}
    assert decision.lock is False and decision.grace[0].ends_at == THU + 61
