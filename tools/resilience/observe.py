"""Records when each part of the system goes away and comes back (M5).

It only watches; a person causes the outage (unplug, stop the server, end the process). Every
signal has its own thread, so a probe that waits for a timeout does not delay the others.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

POLL_SEC = 0.25


@dataclass
class Track:
    """Changes of one yes/no signal: [(seconds since start, value)], first entry at ~0."""

    changes: list[tuple[float, bool]] = field(default_factory=list)

    def add(self, t: float, value: bool) -> None:
        if not self.changes or self.changes[-1][1] != value:
            self.changes.append((t, value))

    def outages(self) -> list[tuple[float, float | None]]:
        """[(down at, up again at or None)]"""
        out: list[tuple[float, float | None]] = []
        for i, (t, up) in enumerate(self.changes):
            if not up:
                out.append((t, self.changes[i + 1][0] if i + 1 < len(self.changes) else None))
        return out


@dataclass
class Snapshot:
    """What the service reports at one moment."""

    t: float
    used_sec: float
    policy_version: int | None
    contact_ago_sec: float | None  # since the last good heartbeat


@dataclass
class Recording:
    tracks: dict[str, Track]
    snapshots: list[Snapshot]
    seconds: float

    def synced_after(self, t: float) -> float | None:
        """First moment after `t` at which the service had talked to the server again."""
        for s in self.snapshots:
            if s.contact_ago_sec is not None and s.t - s.contact_ago_sec >= t:
                return s.t - s.contact_ago_sec
        return None

    def around(self, start: float, end: float) -> tuple[Snapshot, Snapshot] | None:
        before = [s for s in self.snapshots if s.t <= start]
        after = [s for s in self.snapshots if s.t >= end]
        return (before[-1], after[0]) if before and after else None


def record(
    probes: Mapping[str, Callable[[], bool]],
    snapshot: Callable[[], tuple[float, int | None, float | None] | None],
    seconds: float,
    *,
    on_change: Callable[[float, str, bool], Any] = lambda *_: None,
    stop: threading.Event | None = None,
) -> Recording:
    """`snapshot` returns (used_sec, policy_version, contact_ago_sec), or None if no answer."""
    stop = stop or threading.Event()
    start = time.monotonic()
    tracks = {name: Track() for name in probes}
    snapshots: list[Snapshot] = []

    def watch(name: str, probe: Callable[[], bool]) -> None:
        while not stop.is_set():
            asked = time.monotonic() - start
            value = probe()
            # Down since the question was asked; up since the answer came.
            t = time.monotonic() - start if value else asked
            before = len(tracks[name].changes)
            tracks[name].add(t, value)
            if len(tracks[name].changes) > before:
                on_change(t, name, value)
            stop.wait(POLL_SEC)

    def snap() -> None:
        while not stop.is_set():
            got = snapshot()
            if got is not None:
                snapshots.append(Snapshot(time.monotonic() - start, *got))
            stop.wait(POLL_SEC)

    threads = [threading.Thread(target=watch, args=item, daemon=True) for item in probes.items()]
    threads.append(threading.Thread(target=snap, daemon=True))
    for t in threads:
        t.start()
    with suppress(KeyboardInterrupt):  # Ctrl+C ends the test early, the summary still comes
        stop.wait(seconds)
    stop.set()
    for t in threads:
        t.join(timeout=10)
    return Recording(tracks, snapshots, time.monotonic() - start)
