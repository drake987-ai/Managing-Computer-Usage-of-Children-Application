"""The M4 benchmark tool: statistics, charts and report files (no timing assertions here)."""

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest

from dns_proxy.proxy import ProxyConfig
from tools.acceptance import ROOT
from tools.bench import charts, measure
from tools.bench.__main__ import SERIES, write_results
from tools.bench.agent_proc import ReadOnlyProcesses, build
from tools.bench.measure import percentile
from winapi.fakes import FakeLocker


def test_percentile() -> None:
    """M4: p50/p95 nội suy tuyến tính, không phụ thuộc thứ tự mẫu."""
    assert percentile([4, 1, 3, 2], 50) == 2.5
    assert percentile(list(range(101)), 95) == 95
    assert percentile([7], 95) == 7
    with pytest.raises(ValueError):
        percentile([], 50)


@pytest.mark.parametrize(
    ("top", "step"), [(1.2, 0.5), (2.0, 0.5), (0.3, 0.1), (950, 200), (2127, 500), (30, 10)]
)
def test_axis_steps_are_round(top: float, step: float) -> None:
    """M4: vạch chia trục là số tròn."""
    assert charts.nice_step(top) == pytest.approx(step)


def test_report_has_table_samples_and_valid_charts(tmp_path: Path) -> None:
    """M4: mỗi loại số liệu có trong bảng và tệp mẫu; biểu đồ là SVG hợp lệ, không tải gì từ
    ngoài (CAM3)."""
    data = {key: [float(i % 7 + 1) for i in range(30)] for key in SERIES}
    data["agent_cached"] = []  # e.g. no answer at all: shown as missing, not as zero
    write_results(tmp_path, data, "Thử nghiệm.")
    table = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert all(f"| {name} |" in table for name, _ in SERIES.values())
    assert "| DNS qua agent, hỏi lại | ms | 0 | — | — | — | — |" in table
    rows = list(csv.DictReader((tmp_path / "mau_do.csv").open(encoding="utf-8-sig")))
    assert len(rows) == 30 * (len(SERIES) - 1)
    for name in ("cpu.svg", "dns.svg", "do_tre.svg"):
        svg = (tmp_path / name).read_text(encoding="utf-8")
        ElementTree.fromstring(svg)  # noqa: S314 — our own output
        assert "http" not in svg.replace('xmlns="http://www.w3.org/2000/svg"', "")


def test_bench_agent_cannot_touch_the_computer(tmp_path: Path) -> None:
    """M4, NT6: agent dùng để đo không khóa máy, không đổi DNS/tường lửa, không đóng chương
    trình thật."""
    host = build(tmp_path, 9)
    host.start()
    try:
        assert isinstance(host.runtime.lock.locker, FakeLocker)
        assert host.runtime.dns_guard is None
        assert isinstance(host.runtime.apps.processes, ReadOnlyProcesses)
        assert host.runtime.apps.processes.kill(4, 0.0) is False
        assert host.proxy.resolver.config.upstreams == (("127.0.0.1", 9),)
    finally:
        host.stop()


def test_measuring_the_service_needs_no_server_packages() -> None:
    """M4: đo service trên máy ảo chạy được bằng venv của agent (không có uvicorn, FastAPI)."""
    code = (
        "import sys; sys.modules.update(uvicorn=None, fastapi=None, sqlalchemy=None); "
        "import tools.bench.__main__"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)  # noqa: S603
    assert done.returncode == 0, done.stderr


def test_first_question_is_not_answered_from_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    """M4: DNS gốc được hỏi nháp trước; agent chỉ bị hỏi sau khi đã quên tên miền."""
    asked: list[str] = []
    times = iter((1600.0, 4.0, 5.0, 0.5))

    def query(server: tuple[str, int], _name: str) -> tuple[float, object]:
        asked.append(server[0])
        return next(times), object()

    monkeypatch.setattr(measure, "_query", query)
    monkeypatch.setattr(measure, "block_50", list)
    result = measure.dns_latency(("agent", 53), ("upstream", 53), ["olm.vn"])
    assert asked == ["upstream", "upstream", "agent", "agent"]
    assert result == {"direct": [4.0], "agent_new": [5.0], "agent_cached": [0.5], "blocked": []}
    assert ProxyConfig.cache_max_ttl < measure.CACHE_SEC
