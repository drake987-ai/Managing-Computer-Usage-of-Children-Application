"""The measurements of M4. Every series has at least 30 samples."""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import httpx
import psutil
from dnslib import DNSRecord

from tests.domain_sets import block_50, edu_20, ent_10
from tools.acceptance.dns_check import BLOCKED, addresses
from tray_ui.http_client import HttpServiceClient, ServiceUnavailableError

SAMPLES = 30
PEAK_QPS = 50
POLL_SEC = 0.02
TIMEOUT_SEC = 90.0
CACHE_SEC = 65.0  # the agent remembers an answer for at most 60 s (ProxyConfig.cache_max_ttl)


def percentile(values: list[float], p: float) -> float:
    """Linear interpolation between the closest ranks."""
    if not values:
        raise ValueError("không có mẫu nào")
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    low = int(k)
    high = min(low + 1, len(s) - 1)
    return s[low] + (s[high] - s[low]) * (k - low)


# --- CPU and memory -------------------------------------------------------------------------


@contextmanager
def tray(client: HttpServiceClient) -> Iterator[None]:
    """What the tray icon does all the time: heartbeat every 5 s, state every second."""
    stop = threading.Event()

    def loop() -> None:
        n = 0
        while not stop.wait(1.0):
            try:
                if n % 5 == 0:
                    client.heartbeat(0.0, None)
                client.state()
            except ServiceUnavailableError:
                pass
            n += 1

    client.heartbeat(0.0, None)
    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)


@contextmanager
def dns_load(server: tuple[str, int], qps: int = PEAK_QPS) -> Iterator[None]:
    stop = threading.Event()
    names = [r["host"] for r in block_50() + edu_20() + ent_10()]

    def loop() -> None:
        i, due = 0, time.perf_counter()
        while not stop.is_set():
            _query(server, names[i % len(names)])
            i, due = i + 1, due + 1 / qps
            stop.wait(max(0.0, due - time.perf_counter()))

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)


def cpu_ram(pid: int, samples: int = SAMPLES, interval: float = 1.0) -> list[tuple[float, float]]:
    """[(CPU % of the whole computer, as in Task Manager; memory in MB)]"""
    proc = psutil.Process(pid)
    cores = psutil.cpu_count() or 1
    proc.cpu_percent(None)
    out = []
    for _ in range(samples):
        time.sleep(interval)
        out.append((proc.cpu_percent(None) / cores, proc.memory_info().rss / 2**20))
    return out


# --- DNS ------------------------------------------------------------------------------------


def _query(server: tuple[str, int], name: str) -> tuple[float, DNSRecord | None]:
    """(milliseconds, reply or None)"""
    question = DNSRecord.question(name)
    started = time.perf_counter()
    try:
        packet = question.send(*server, timeout=3.0)
    except OSError:
        return (time.perf_counter() - started) * 1000, None
    took = (time.perf_counter() - started) * 1000
    return took, DNSRecord.parse(packet)


def dns_latency(
    agent: tuple[str, int], upstream: tuple[str, int], names: list[str]
) -> dict[str, list[float]]:
    """Each name is asked without the agent, then through it twice (new, then remembered).
    One question before that is not counted: upstream looks the name up on the Internet then, and
    that time must not end up in "direct" only. The agent must not know the names yet (CACHE_SEC).
    Unanswered questions are left out, so a series can be shorter than `names`."""
    out: dict[str, list[float]] = {"direct": [], "agent_new": [], "agent_cached": [], "blocked": []}
    for name in names:
        _query(upstream, name)
        for key, server in (("direct", upstream), ("agent_new", agent), ("agent_cached", agent)):
            ms, reply = _query(server, name)
            if reply is not None:
                out[key].append(ms)
    for row in block_50():
        ms, reply = _query(agent, row["host"])
        if addresses(reply) == [BLOCKED]:
            out["blocked"].append(ms)
    return out


# --- dashboard → child's computer ------------------------------------------------------------


def _wait(read: Callable[[], Any], old: Any, started: float) -> float:
    while (value := read()) == old:
        if time.perf_counter() - started > TIMEOUT_SEC:
            raise TimeoutError("máy trẻ không áp thay đổi trong 90 giây")
        time.sleep(POLL_SEC)
    if value is None:
        raise RuntimeError("agent mất chính sách khi đang đo")
    return (time.perf_counter() - started) * 1000


def policy_latency(
    web: httpx.Client, child_id: int, client: HttpServiceClient, samples: int = SAMPLES
) -> list[float]:
    """Parent saves a new quota → the agent's *decision* uses it (not just received it)."""
    url = f"/parent/children/{child_id}/policy"
    original = web.get(url).raise_for_status().json()["body"]
    raised = {
        **original,
        "quota": {k: v - 1 if v >= 1440 else v + 1 for k, v in original["quota"].items()},
    }

    def limit() -> Any:
        return client.today()["limit_sec"]

    out: list[float] = []
    changed = False
    rng = random.Random()  # noqa: S311 — spreads the samples over the agent's 1 s tick
    try:
        for i in range(samples):
            time.sleep(rng.uniform(0.0, 1.0))  # any moment inside a tick, not just after one
            old = limit()
            started = time.perf_counter()
            changed = i % 2 == 0
            web.post(url, json=raised if changed else original).raise_for_status()
            out.append(_wait(limit, old, started))
    finally:
        if changed:
            web.post(url, json=original).raise_for_status()
    return out


def command_latency(
    web: httpx.Client, child_id: int, client: HttpServiceClient, samples: int = SAMPLES
) -> list[float]:
    """Parent gives +15 minutes → the agent's decision includes them (lab only: it really
    adds time)."""

    def limit() -> Any:
        return client.today()["limit_sec"]  # quota + time given by the parent

    out: list[float] = []
    rng = random.Random()  # noqa: S311
    for _ in range(samples):
        time.sleep(rng.uniform(0.0, 1.0))
        old = limit()
        started = time.perf_counter()
        web.post(
            f"/parent/children/{child_id}/commands", json={"type": "add_minutes", "minutes": 15}
        ).raise_for_status()
        out.append(_wait(limit, old, started))
    return out
