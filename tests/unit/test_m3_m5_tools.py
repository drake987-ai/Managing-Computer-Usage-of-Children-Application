"""Tools behind the manual tests: outage observer (M5) and bypass attempts (M3)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from tools.bypass import __main__ as bypass_cli
from tools.bypass import checks
from tools.resilience.observe import Recording, Snapshot, Track, record
from tools.resilience.report import FILTER, SERVER, SERVICE, WEB, summary


def _track(*changes: tuple[float, bool]) -> Track:
    return Track(list(changes))


def _recording(snapshots: list[Snapshot], **tracks: Track) -> Recording:
    up = {name: _track((0, True)) for name in (SERVICE, FILTER, WEB, SERVER)}
    return Recording(up | tracks, snapshots, 600)


def test_record_measures_an_outage() -> None:
    """M5: đo được lúc mất và lúc có lại của từng phần, kể cả khi phần khác trả lời chậm."""
    start = time.monotonic()

    def flaky() -> bool:
        return not 0.5 < time.monotonic() - start < 1.5

    def slow() -> bool:
        time.sleep(0.6)
        return True

    rec = record({"a": flaky, "b": slow}, lambda: (1.0, 2, 3.0), 2.2)
    [(down, up)] = rec.tracks["a"].outages()
    assert down == pytest.approx(0.5, abs=0.4) and up == pytest.approx(1.5, abs=0.4)
    assert rec.tracks["b"].outages() == []
    assert rec.snapshots[0].policy_version == 2


def test_summary_of_a_network_outage() -> None:
    """M5, P-4: mất mạng → báo thời gian gián đoạn, luật còn hiệu lực, thời gian đồng bộ lại."""
    snaps = [Snapshot(t, float(t), 4, t if t < 340 else t - 330.0) for t in range(0, 400, 10)]
    rows = dict(summary(_recording(snaps, **{SERVER: _track((0, True), (100, False), (300, True))}),
                        "mang"))  # fmt: skip
    assert rows["Kết nối được máy chủ OpenGuard: gián đoạn"] == "200,0 giây"
    assert rows["Khi mất kết nối, bộ lọc"] == "vẫn chặn"
    assert rows["Khi mất kết nối, giờ dùng tăng thêm"] == "200,0 giây"
    assert rows["Có kết nối lại → đồng bộ xong"] == "30,0 giây"


def test_summary_reports_problems_too() -> None:
    """M5: bộ lọc hở, chưa đồng bộ lại hoặc không có sự cố nào đều được nói rõ."""
    down = {SERVER: _track((0, True), (100, False), (300, True))}
    leak = _recording([], **down, **{FILTER: _track((0, True), (150, False), (160, True))})
    rows = dict(summary(leak, "may-chu"))
    assert rows["Khi mất kết nối, bộ lọc"] == "có lúc ngừng chặn"
    assert rows["Có kết nối lại → đồng bộ xong"] == "chưa có lại"
    assert "không thấy sự cố" in dict(summary(_recording([]), "kill"))["Kết luận"]


def test_summary_of_a_killed_agent() -> None:
    """M5: agent bị kill → thời gian service có lại, giờ đã dùng và luật không mất."""
    snaps = [Snapshot(9, 500, 4, 1), Snapshot(18, 501, 4, 1)]
    killed = _recording(snaps, **{SERVICE: _track((0, True), (10, False), (17.5, True))})
    rows = dict(summary(killed, "kill"))
    assert rows["Service agent trả lời: gián đoạn"] == "7,5 giây"
    assert rows["Giờ đã dùng trước → sau"] == "500 → 501 giây"
    assert rows["Phiên bản luật trước → sau"] == "4 → 4"


@pytest.mark.parametrize(
    ("answer", "works"),
    [(["104.20.26.136"], True), (["0.0.0.0"], False), (["192.168.1.1"], False), ([], False)],  # noqa: S104
)
def test_only_a_public_answer_counts_as_a_bypass(
    monkeypatch: pytest.MonkeyPatch, answer: list[str], works: bool
) -> None:
    """M3: bị chặn, không trả lời hay địa chỉ của router đều không tính là vượt được."""
    monkeypatch.setattr(checks, "addresses", lambda _reply: answer)
    monkeypatch.setattr(checks, "udp_asker", lambda *_a: lambda _name: None)
    assert checks.other_dns().works is works


def test_bypass_runs_are_kept_side_by_side(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """M3, CAM4: kết quả trước/sau khi cài agent nằm chung một tệp để so sánh; tên miền thử là
    tên trung tính."""
    monkeypatch.setattr(bypass_cli, "run", lambda *_a: [checks.Attempt("X", True, "ok")])
    out = tmp_path / "m3.csv"
    assert bypass_cli.main(["--out", str(out), "truoc"]) == 0
    assert bypass_cli.main(["--out", str(out), "sau"]) == 0
    lines = out.read_text(encoding="utf-8-sig").splitlines()
    assert len(lines) == 3 and ",truoc," in lines[1] and ",sau," in lines[2]
    assert checks.NAME == "example.org"
