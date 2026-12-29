"""Automatic acceptance checks: safe on any computer (no admin rights, no real screen lock,
no DNS change, no outside traffic). Uses the agent's own code, not copies of its logic."""

from __future__ import annotations

import hashlib
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from dnslib import QTYPE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSLogger, DNSServer

from dns_proxy.proxy import DnsProxy, ProxyConfig
from dns_proxy.rules import DomainRules
from enforcer.apps import AppController
from enforcer.lock import LockController
from engine.policy_model import SignedPolicy
from engine.timekeeper import Timekeeper, get_zone
from engine.usage import UsageMeter
from service.runtime import APP_SCAN_SEC, AgentRuntime
from storage import AgentStore
from tests.domain_sets import BLOCK_TEST_CATEGORIES, BLOCK_TEST_DOMAINS
from tools.acceptance.dns_check import check_dns, udp_asker
from tools.acceptance.report import Result
from winapi.fakes import FakeActivity, FakeLocker
from winapi.processes import ProcessInfo, PsutilProcesses

TZ = "Asia/Ho_Chi_Minh"
T0 = datetime(2026, 12, 17, 10, tzinfo=get_zone(TZ)).timestamp()  # a Thursday, 10:00
SET_BY = "Phụ huynh"
OPEN, CLOSED = ["1" * 48] * 7, ["0" * 48] * 7
UPSTREAM_IP = "203.0.113.10"  # documentation range (RFC 5737)


def make_policy(version: int = 1, **over: Any) -> SignedPolicy:
    body: dict[str, Any] = {
        "timezone": TZ,
        "quota": {"weekday_min": 3, "weekend_min": 3},
        "schedule": OPEN,
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "apps": {"block": [], "allow": []},
        "app_groups": [],
        "offline": {"max_days": 7, "on_expire": "keep_last_signed"},
        "paused_until": None,
    }
    body.update(over)
    return SignedPolicy(version, version, 1, SET_BY, body, document_json="{}", sig="")


class Policies:
    def __init__(self, policy: SignedPolicy) -> None:
        self.current = policy


class Clocks:
    """Windows clock (`wall`, can be changed) and monotonic clock (`mono`, cannot)."""

    def __init__(self) -> None:
        self.wall, self.mono = T0, 1000.0

    def advance(self, sec: float) -> None:
        self.wall += sec
        self.mono += sec


class TimedLocker(FakeLocker):
    """Notes when the service asks Windows to lock, instead of locking this computer."""

    def __init__(self, activity: FakeActivity, now: Callable[[], float]) -> None:
        super().__init__(activity)
        self.now, self.at = now, None

    def lock(self) -> bool:
        if self.at is None:
            self.at = self.now()
        return super().lock()


class Agent:
    """The service's main loop with a stand-in for the lock screen and the keyboard."""

    def __init__(self, folder: Path, policy: SignedPolicy, clocks: Clocks | None = None) -> None:
        wall = (lambda: clocks.wall) if clocks else time.time
        mono = (lambda: clocks.mono) if clocks else time.monotonic
        self.store = AgentStore(folder / "agent.db")
        self.keeper = Timekeeper(self.store, monotonic=mono, wall=wall)
        self.policies = Policies(policy)
        self.activity = FakeActivity(idle_sec=0.0)
        self.locker = TimedLocker(self.activity, mono)
        self.runtime = AgentRuntime(
            self.store,
            self.keeper,
            self.policies,
            self.activity,
            lock=LockController(self.locker, clock=wall),
            monotonic=mono,
        )

    def used(self) -> float:
        return self.store.usage(self.keeper.day_key(TZ)).get("daily", 0.0)


def _step(rng: random.Random) -> float:
    """Time between two service ticks: about 1 s, never exact, sometimes a busy computer."""
    return rng.uniform(3.0, 6.0) if rng.random() < 0.01 else rng.uniform(0.95, 1.15)


def check_quota(folder: Path) -> Result:
    clocks, rng = Clocks(), random.Random(1)  # noqa: S311 — repeatable jitter, not security
    agent, start = Agent(folder, make_policy(), clocks), clocks.mono
    while agent.locker.at is None and clocks.mono < start + 600:
        agent.runtime.tick()
        clocks.advance(_step(rng))
    agent.store.close()
    took = None if agent.locker.at is None else agent.locker.at - start
    return Result(
        "F1-1",
        "Quota 3 phút + ân hạn 60 giây → khóa ở giây 240 (trễ ≤ 5 giây)",
        "không khóa" if took is None else f"khóa ở giây {took:.1f}",
        took is not None and 239 <= took <= 245,
        "vòng lặp service thật, đồng hồ giả lập, nhịp không đều",
    )


def check_schedule(folder: Path, trials: int = 5) -> Result:
    """Real time: the parent closes the current slot at a random moment inside a tick."""
    delays: list[float] = []
    rng = random.Random()  # noqa: S311
    for i in range(trials):
        sub = folder / f"lich{i}"
        sub.mkdir()
        agent = Agent(sub, make_policy(quota={"weekday_min": 600, "weekend_min": 600}))
        changed = time.monotonic() + rng.uniform(0.1, 1.1)
        swapped = False
        next_tick = time.monotonic()
        while agent.locker.at is None and time.monotonic() < changed + 8:
            now = time.monotonic()
            if not swapped and now >= changed:
                agent.policies.current = make_policy(
                    2, schedule=CLOSED, quota={"weekday_min": 600, "weekend_min": 600}
                )
                swapped, changed = True, now
            if now >= next_tick:
                agent.runtime.tick()
                next_tick = now + 1.0
            time.sleep(0.01)
        agent.store.close()
        delays.append(float("inf") if agent.locker.at is None else agent.locker.at - changed)
    return Result(
        "F1-2",
        "Ngoài khung giờ → ra lệnh khóa trong 5 giây",
        f"chậm nhất {max(delays):.2f} giây ({trials} lần)",
        max(delays) <= 5,
        "vòng lặp service thật, thời gian thật; chưa gồm lúc Windows vẽ màn hình khóa",
    )


def check_usage(folder: Path, runs: int = 5) -> Result:
    """One simulated hour per run with uneven ticks."""
    errors: list[float] = []
    for seed in range(runs):
        rng = random.Random(seed)  # noqa: S311
        meter = UsageMeter(store := AgentStore(folder / f"gio{seed}.db"))
        activity, t = FakeActivity(idle_sec=0.0), T0
        meter.tick(t, activity.sample(), tz=TZ)
        while t < T0 + 3600:
            t = min(t + _step(rng), T0 + 3600)
            meter.tick(t, activity.sample(), tz=TZ)
        errors.append(sum(store.usage("2026-12-17").values()) - 3600)
        store.close()
    worst = max(errors, key=abs)
    return Result(
        "F1-3",
        "Sai số ≤ ±30 giây mỗi giờ",
        f"lệch nhiều nhất {worst:+.1f} giây/giờ ({runs} lần)",
        abs(worst) <= 30,
        "bộ đếm thật, giả lập 1 giờ với nhịp không đều",
    )


def check_clock_back(folder: Path) -> Result:
    clocks = Clocks()
    agent = Agent(folder, make_policy(quota={"weekday_min": 90, "weekend_min": 90}), clocks)
    agent.keeper.on_server_time(clocks.wall)

    def run(seconds: int) -> float:
        for _ in range(seconds):
            agent.runtime.tick()
            clocks.advance(1)
        return agent.runtime.decision.remaining_sec  # type: ignore[union-attr,return-value]

    before = run(60)
    clocks.wall -= 3 * 3600
    after = run(60)
    report, _ = agent.keeper.tamper_report()
    agent.store.close()
    noticed = bool(report["detected"])
    return Result(
        "F1-5",
        "Lùi đồng hồ 3 giờ: quota không tăng, có ghi nhận",
        f"giờ còn lại {before:.0f} → {after:.0f} giây sau 60 giây dùng tiếp; "
        + (f"ghi nhận lệch {report['delta_sec']:.0f} giây" if noticed else "không ghi nhận"),
        after < before and noticed,
        "vòng lặp service thật, đồng hồ giả lập",
    )


class OnlyChild:
    """Real process list limited to the one process this check started, so that nothing else
    on the computer can be closed."""

    def __init__(self, pid: int) -> None:
        self.pid, self.real = pid, PsutilProcesses()

    def list(self) -> list[ProcessInfo]:
        return [p for p in self.real.list() if p.pid == self.pid]

    def kill(self, pid: int, create_time: float) -> bool:
        return pid == self.pid and self.real.kill(pid, create_time)


def check_renamed_app(folder: Path) -> Result:
    target = "Đổi tên thành game.exe vẫn bị nhận ra và đóng"
    method = "tiến trình thật: bản sao PING.EXE đổi tên, luật chặn chỉ theo SHA-256"
    source = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "PING.EXE"
    if sys.platform != "win32" or not source.exists():
        return Result("F2-1", target, "chỉ chạy được trên Windows", None, method)
    game = folder / "game.exe"
    shutil.copyfile(source, game)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    child = subprocess.Popen(  # noqa: S603 — fixed local copy of a Windows tool
        [str(game), "-n", "30", "127.0.0.1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    started = time.monotonic()
    notices: list[Any] = []
    try:
        apps = AppController(OnlyChild(child.pid), notices=notices.append)
        apps.update_policy({"apps": {"block": [{"sha256": digest}], "allow": []}}, SET_BY, 1)
        while child.poll() is None and time.monotonic() < started + 10:
            time.sleep(APP_SCAN_SEC)
            apps.scan()
            time.sleep(0.05)
        took = time.monotonic() - started
        closed = child.poll() is not None
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
    explained = any(n.app == "game.exe" and n.set_by == SET_BY for n in notices)
    return Result(
        "F2-1",
        target,
        (f"bị đóng sau {took:.1f} giây" if closed else "không bị đóng")
        + (", có lời giải thích" if explained else ", không có lời giải thích"),
        closed and explained,
        method,
    )


class LocalUpstream(BaseResolver):
    """Answers every A question with a documentation address: no query leaves the computer."""

    def resolve(self, request: DNSRecord, handler: Any) -> DNSRecord:
        reply = request.reply()
        if request.q.qtype == QTYPE.A:
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(UPSTREAM_IP), ttl=60))
        return reply


def check_dns_local() -> list[Result]:
    quiet = DNSLogger(
        log="-request,-reply,-recv,-send,-truncated,-error,-data", logf=lambda _: None
    )
    upstream = DNSServer(LocalUpstream(), address="127.0.0.1", port=0, logger=quiet)
    upstream.start_thread()
    body = {
        "domains": {"block": list(BLOCK_TEST_DOMAINS)},
        "categories_blocked": list(BLOCK_TEST_CATEGORIES),
        "safesearch": True,
        "doh_block": True,
    }
    proxy = DnsProxy(
        ProxyConfig(upstreams=(("127.0.0.1", upstream.server.server_address[1]),), port=0),
        DomainRules.from_policy(body, SET_BY),
    )
    proxy.start()
    try:
        return check_dns(
            udp_asker("127.0.0.1", proxy.ports[0]), "proxy DNS thật qua UDP, upstream giả lập"
        )
    finally:
        proxy.stop()
        upstream.stop()
        upstream.server.server_close()


def run_auto() -> list[Result]:
    results: list[Result] = []
    with tempfile.TemporaryDirectory(prefix="ogk-nghiem-thu-") as tmp:
        for i, check in enumerate(
            (check_quota, check_schedule, check_usage, check_clock_back, check_renamed_app)
        ):
            folder = Path(tmp) / str(i)
            folder.mkdir()
            results.append(check(folder))
    return results + check_dns_local()
