"""The acceptance tool itself (P5-T2): it must pass on a good agent and fail on a bad one."""

from __future__ import annotations

import csv
from collections.abc import Callable
from pathlib import Path

import pytest
from dnslib import RCODE, RR, A, DNSRecord
from fastapi.testclient import TestClient

from tools.acceptance.auto import run_auto
from tools.acceptance.dns_check import check_dns
from tools.acceptance.report import Result, append_csv, exit_code
from tools.acceptance.watch import observe, summarize
from winapi.activity import ActivitySample


@pytest.mark.windows
def test_automatic_checks_pass() -> None:
    """F1-1, F1-2, F1-3, F1-5, F2-1, F2-3, F2-5, F2-6, NT6: mọi tiêu chí tự động đều đạt."""
    results = run_auto()
    assert {r.code for r in results} == {
        "F1-1", "F1-2", "F1-3", "F1-5", "F2-1", "F2-3", "F2-5", "F2-6", "NT6",
    }  # fmt: skip
    assert [r for r in results if r.passed is False] == []


def test_dns_check_fails_when_nothing_is_filtered() -> None:
    """F2-3, F2-5, F2-6: DNS không lọc → công cụ báo không đạt, không báo nhầm là đạt."""

    def open_resolver(name: str) -> DNSRecord:
        reply = DNSRecord.question(name).reply()
        reply.add_answer(RR(name, rdata=A("203.0.113.10")))
        return reply

    verdicts = [(r.code, r.passed) for r in check_dns(open_resolver, "test")]
    assert verdicts == [
        ("F2-3", False), ("F2-3", True), ("F2-5", False), ("F2-6", False), ("NT6", True),
    ]  # fmt: skip
    assert check_dns(lambda _name: None, "test")[0].passed is False


@pytest.mark.parametrize(("rcode", "verdict"), [(RCODE.NXDOMAIN, True), (RCODE.SERVFAIL, None)])
def test_simulated_names_are_not_missing_data(rcode: int, verdict: bool | None) -> None:
    """F2-3: tên mô phỏng `.example` không có trên Internet là bình thường; lỗi DNS thì không."""

    def real_internet(name: str) -> DNSRecord:
        reply = DNSRecord.question(name).reply()
        if name.endswith(".example"):
            reply.header.rcode = rcode
        else:
            reply.add_answer(RR(name, rdata=A("203.0.113.10")))
        return reply

    edu = check_dns(real_internet, "test")[1]
    assert edu.passed is verdict
    assert ("2 tên mô phỏng" in edu.measured) is (verdict is True)


class World:
    """Fake time: the service's answers and the Windows session as functions of the clock."""

    def __init__(
        self, lock: Callable[[float], bool], locked: Callable[[float], bool], rate: float = 1.0
    ) -> None:
        self.t, self.active = 0.0, 0.0
        self._lock, self._locked, self.rate = lock, locked, rate

    def monotonic(self) -> float:
        return self.t

    def sleep(self, sec: float) -> None:
        if not self._locked(self.t):
            self.active += sec
        self.t += sec

    def state(self) -> dict[str, object]:
        return {"lock": self._lock(self.t)}

    def today(self) -> dict[str, object]:
        return {"day": "2026-12-17", "used_sec": self.active * self.rate}

    def sample(self) -> ActivitySample:
        return ActivitySample(0.0, self._locked(self.t))

    def run(self, seconds: float) -> list[Result]:
        return summarize(observe(self, self, seconds, monotonic=self.monotonic, sleep=self.sleep))


def test_watch_measures_usage_and_lock_delays() -> None:
    """F1-2, F1-3: đo đúng giờ dùng, độ trễ khóa và khóa lại của service."""
    world = World(
        lock=lambda t: t >= 1000,
        locked=lambda t: 1001 <= t < 1100 or t >= 1103,  # child unlocks at 1100
    )
    usage, first, again = world.run(1200)
    assert usage.passed is True
    assert first.passed is True and first.measured.startswith("1.")
    assert again.passed is True and again.measured.startswith(("2.8", "3.0"))


@pytest.mark.parametrize("rate", [0.98, 1.02])
def test_watch_reports_a_wrong_counter(rate: float) -> None:
    """F1-3: bộ đếm sai 2% (72 giây/giờ) → không đạt."""
    assert World(lambda _t: False, lambda _t: False, rate).run(1200)[0].passed is False


def test_watch_reports_a_missing_or_slow_lock() -> None:
    """F1-2: không khóa, khóa chậm, hoặc phụ huynh thêm giờ sau 5 giây chưa khóa → không đạt."""
    never = World(lambda t: t >= 10, lambda _t: False)
    slow = World(lambda t: t >= 10, lambda t: t >= 18)
    given_back = World(lambda t: 10 <= t < 20, lambda _t: False)
    assert [w.run(60)[1].passed for w in (never, slow, given_back)] == [False] * 3


def test_short_or_quiet_watch_is_inconclusive(tmp_path: Path) -> None:
    """F1-2, F1-3: chưa đủ dữ liệu thì ghi rõ, không tính là đạt."""
    results = World(lambda _t: False, lambda _t: False).run(60)
    assert [r.passed for r in results] == [None, None, None]
    assert exit_code(results) == 1
    out = tmp_path / "kq.csv"
    append_csv(out, "watch", results)
    append_csv(out, "watch", results)
    rows = list(csv.DictReader(out.read_text(encoding="utf-8-sig").splitlines()))
    assert len(rows) == 6 and {r["ket_luan"] for r in rows} == {"CHƯA ĐỦ DỮ LIỆU"}


def test_dashboard_form_can_send_a_hash_rule(client: TestClient) -> None:
    """F2-1: form luật ứng dụng gửi được mã SHA-256, để chặn cả khi file bị đổi tên."""
    script = client.get("/static/js/dashboard.js").text
    template = Path(__file__).resolve().parents[2] / "dashboard" / "templates" / "dashboard.html"
    assert 'id="app-rule-sha256"' in template.read_text(encoding="utf-8")
    assert "state.appRules.push({ name, sha256: sha256 || null" in script
