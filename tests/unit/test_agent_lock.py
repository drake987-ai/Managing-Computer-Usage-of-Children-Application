"""D-008/F1-1/F1-2/NT4: lock controller — khóa bằng màn hình khóa Windows, khóa lại ≤ 5 s,
sự kiện `locked`, cửa sổ giải thích (lý do + người đặt luật)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from enforcer.lock import LockController, LockNotice
from engine.decision import PARENT_LOCK, SCHEDULE, ParentLock, Reason, evaluate
from engine.timekeeper import get_zone
from storage.store import validate_event
from winapi.fakes import FakeActivity, FakeLocker

TZ = "Asia/Ho_Chi_Minh"
REASON = Reason(
    SCHEDULE, "Bây giờ là giờ nghỉ theo lịch. Máy mở lại lúc 11:00.", "Mẹ Lan", "schedule", 1.0
)


class Clock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _ctl(locker: FakeLocker, clock: Clock, **kw: Any):
    events: list[dict] = []
    notices: list[LockNotice] = []
    ctl = LockController(locker, events=events.append, notices=notices.append, clock=clock, **kw)
    return ctl, events, notices


def _run(ctl: LockController, act: FakeActivity, clock: Clock, seconds: int, lock: bool = True):
    for _ in range(seconds):
        ctl.tick(lock, REASON if lock else None, act.sample().locked, policy_id=5)
        clock.t += 1


def test_lock_starts_immediately_with_explanation_and_event() -> None:
    """F1-1/F1-2 + NT4: bắt đầu giờ khóa → khóa ngay, tray giải thích lý do + người đặt, 1 event."""
    clock, act = Clock(), FakeActivity()
    locker = FakeLocker(act)
    ctl, events, notices = _ctl(locker, clock)
    tick = ctl.tick(True, REASON, False, policy_id=5)
    assert tick.requested and tick.notified and locker.calls == 1
    assert notices == [LockNotice(SCHEDULE, REASON.message, "Mẹ Lan", 1.0, relock=False)]
    assert [(e["type"], e["subject"], e["policy_id"]) for e in events] == [
        ("locked", "schedule", 5)
    ]
    assert validate_event(events[0]) == events[0]
    _run(ctl, act, clock, 30)  # stays locked: nothing more
    assert locker.calls == 1 and len(events) == 1 and len(notices) == 1


def test_child_unlocks_during_lock_period_is_locked_again_within_5s() -> None:
    """F1-2, D-008: trẻ mở khóa Windows trong giờ khóa → giải thích lại + khóa lại trong ≤ 5 s."""
    clock, act = Clock(), FakeActivity()
    locker = FakeLocker(act)
    ctl, events, notices = _ctl(locker, clock)
    _run(ctl, act, clock, 10)
    act.locked = False  # child typed the Windows password
    opened = clock.t
    while not act.locked:
        ctl.tick(True, REASON, act.sample().locked, policy_id=5)
        clock.t += 1
        assert clock.t - opened <= 5, "chưa khóa lại sau 5 s"
    assert locker.calls == 2
    assert [n.relock for n in notices] == [False, True]
    assert len(events) == 1  # second `locked` within a minute is folded (≤ 1/min)
    clock.t += 60
    act.locked = False
    _run(ctl, act, clock, 5)
    assert act.locked and locker.calls == 3 and len(events) == 2


def test_failed_lock_is_retried_and_not_explained_again() -> None:
    """F1-2, D-008: Windows từ chối → thử lại mỗi 2 s; không spam cửa sổ giải thích."""
    clock, act = Clock(), FakeActivity()
    locker = FakeLocker(act, fail=True)
    ctl, events, notices = _ctl(locker, clock)
    _run(ctl, act, clock, 7)
    assert locker.calls == 4  # t = 0, 2, 4, 6
    assert len(notices) == 1 and events == []
    locker.fail = False
    _run(ctl, act, clock, 3)
    assert act.locked and len(events) == 1


def test_request_accepted_but_session_still_open_is_retried_after_settle() -> None:
    """F1-2, D-008: yêu cầu khóa được nhận nhưng phiên vẫn mở sau 3 s → gửi lại."""
    clock, act = Clock(), FakeActivity()
    locker = FakeLocker(None)  # accepts but nothing happens
    ctl, _events, notices = _ctl(locker, clock)
    _run(ctl, act, clock, 4)
    assert locker.calls == 2 and len(notices) == 1


def test_lock_period_ends_nothing_to_undo() -> None:
    """F1-1: hết giờ khóa (PH thêm giờ / lịch mở) → không khóa nữa; lần khóa sau lại báo đủ."""
    clock, act = Clock(), FakeActivity()
    locker = FakeLocker(act)
    ctl, events, notices = _ctl(locker, clock)
    _run(ctl, act, clock, 3)
    _run(ctl, act, clock, 3, lock=False)
    assert not ctl.locking
    act.locked = False
    _run(ctl, act, clock, 5, lock=False)
    assert locker.calls == 1
    clock.t += 120
    _run(ctl, act, clock, 1)
    assert locker.calls == 2 and [n.relock for n in notices] == [False, False] and len(events) == 2


def test_locker_errors_do_not_break_the_tick() -> None:
    """M5: lỗi API Windows không làm vỡ vòng lặp service."""

    class Broken:
        def lock(self) -> bool:
            raise OSError("boom")

    clock = Clock()
    ctl = LockController(Broken(), clock=clock)
    assert ctl.tick(True, REASON, False).requested is True


@pytest.mark.parametrize(
    ("closed", "parent"),
    [(True, None), (False, ParentLock("Bố Minh", "Đi ăn cơm nào!"))],
)
def test_engine_plus_controller_lock_within_5s(closed: bool, parent: ParentLock | None) -> None:
    """F1-2/F4-2: đăng nhập ngoài khung giờ (hoặc PH bấm khóa ngay) → màn hình khóa trong ≤ 5 s,
    cửa sổ giải thích nêu đúng người đặt luật."""
    start = datetime(2026, 12, 17, 10, 5, tzinfo=get_zone(TZ)).timestamp()  # Thursday
    row = "1" * 20 + "00" + "1" * 26 if closed else "1" * 48  # 10:00–11:00 closed
    body = {
        "timezone": TZ,
        "quota": {"weekday_min": 90, "weekend_min": 120},
        "schedule": [row] * 7,
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "offline": {"max_days": 7, "on_expire": "keep_last_signed"},
        "paused_until": None,
    }
    clock, act = Clock(start), FakeActivity()
    locker = FakeLocker(act)
    ctl, events, notices = _ctl(locker, clock)
    state = None
    for _ in range(5):
        decision, state = evaluate(body, "Mẹ Lan", clock.t, {"daily": 0}, state, parent_lock=parent)
        ctl.tick(decision.lock, decision.lock_reason, act.sample().locked, policy_id=9)
        clock.t += 1
        if act.locked:
            break
    assert act.locked
    assert notices[0].set_by == ("Bố Minh" if parent else "Mẹ Lan")
    assert notices[0].code == (PARENT_LOCK if parent else SCHEDULE)
    assert events[0]["subject"] == ("parent" if parent else "schedule")
