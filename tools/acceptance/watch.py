"""Watches the installed agent from the child's Windows session (test VM only).

Reads the same local API as the tray and compares it with an independent stopwatch:
* used time counted by the service ↔ time the session was really in use (F1-3);
* the service decides to lock ↔ Windows shows the lock screen (F1-1, F1-2);
* the child unlocks during a lock period ↔ locked again (F1-2, D-008).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from engine.usage import IDLE_LIMIT_SEC
from tools.acceptance.report import Result

POLL_SEC = 0.2
MIN_USAGE_SEC = 600  # shorter runs say nothing about an error per hour
LOCK_LIMIT_SEC = 5.0
METHOD = "service thật trên VM, đồng hồ độc lập của script"


class Service(Protocol):
    def state(self) -> dict[str, Any]: ...
    def today(self) -> dict[str, Any]: ...


@dataclass
class Observation:
    active_sec: float = 0.0
    counted_sec: float | None = None  # None: the day changed, the counter restarted
    lock_delays: list[float] = field(default_factory=list)
    relock_delays: list[float] = field(default_factory=list)
    never_locked: int = 0


def observe(
    service: Service,
    probe: Any,
    seconds: float,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Any] = time.sleep,
) -> Observation:
    obs = Observation()
    first = service.today()
    start = last = monotonic()
    was_locked: bool | None = None  # Windows session
    wanted = bool(service.state()["lock"])
    waiting: tuple[float, list[float]] | None = None
    while (now := monotonic()) - start < seconds:
        sample = probe.sample()
        in_use = not sample.locked and (
            sample.idle_sec is None or sample.idle_sec <= IDLE_LIMIT_SEC
        )
        if in_use:
            obs.active_sec += now - last
        last = now

        lock = bool(service.state()["lock"])
        if lock and not wanted and was_locked is not True:
            waiting = (now, obs.lock_delays)
        elif lock and was_locked and not sample.locked:
            waiting = (now, obs.relock_delays)
        if waiting is not None and sample.locked:
            waiting[1].append(now - waiting[0])
            waiting = None
        elif waiting is not None and not lock:  # the parent gave time back
            obs.never_locked += now - waiting[0] > LOCK_LIMIT_SEC
            waiting = None
        wanted, was_locked = lock, sample.locked
        sleep(POLL_SEC)
    if waiting is not None and monotonic() - waiting[0] > LOCK_LIMIT_SEC:
        obs.never_locked += 1
    end = service.today()
    if end["day"] == first["day"]:
        obs.counted_sec = float(end["used_sec"]) - float(first["used_sec"])
    return obs


def _delays(code: str, target: str, delays: list[float], failed: int) -> Result:
    if failed:
        return Result(code, target, f"{failed} lần không khóa trong 5 giây", False, METHOD)
    if not delays:
        return Result(code, target, "chưa xảy ra lần nào khi quan sát", None, METHOD)
    text = ", ".join(f"{d:.1f}" for d in delays)
    return Result(
        code, target, f"{text} giây ({len(delays)} lần)", max(delays) <= LOCK_LIMIT_SEC, METHOD
    )


def summarize(obs: Observation) -> list[Result]:
    target = "Sai số ≤ ±30 giây mỗi giờ"
    if obs.counted_sec is None:
        usage = Result("F1-3", target, "sang ngày mới khi đang đo — đo lại", None, METHOD)
    else:
        diff = obs.counted_sec - obs.active_sec
        text = (
            f"service đếm {obs.counted_sec:.0f} giây, đồng hồ {obs.active_sec:.0f} giây "
            f"(lệch {diff:+.1f})"
        )
        if obs.active_sec < MIN_USAGE_SEC:
            usage = Result("F1-3", target, text + "; cần dùng máy ≥ 10 phút", None, METHOD)
        else:
            per_hour = diff * 3600 / obs.active_sec
            usage = Result(
                "F1-3", target, f"{text} = {per_hour:+.1f} giây/giờ", abs(per_hour) <= 30, METHOD
            )
    return [
        usage,
        _delays("F1-2", "Hết giờ → Windows khóa trong 5 giây", obs.lock_delays, obs.never_locked),
        _delays("F1-2", "Mở khóa trong giờ nghỉ → khóa lại trong 5 giây", obs.relock_delays, 0),
    ]
