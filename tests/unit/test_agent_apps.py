"""F2-1/F2-2/NT4: app controller — chặn theo tên và SHA-256, đóng app + giải thích, sự kiện app."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from enforcer.apps import (
    APP_RULE,
    DEFAULT_BLOCK_MESSAGE,
    AppAction,
    AppBlockNotice,
    AppController,
    AppRules,
    ExeHasher,
    is_protected,
)
from engine.decision import GROUP_BUDGET, Reason
from storage.store import validate_event
from winapi.fakes import FakeProcesses
from winapi.processes import ProcessInfo, PsutilProcesses

WINDIR = os.path.normcase(os.path.abspath(r"C:\Windows")) + os.sep


class Clock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _exe(tmp_path: Path, name: str, content: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _policy(block=(), allow=(), groups=()) -> dict:
    return {"apps": {"block": list(block), "allow": list(allow)}, "app_groups": list(groups)}


def _controller(procs: FakeProcesses, clock: Clock | None = None, **kw):
    events: list[dict] = []
    notices: list[AppBlockNotice] = []
    ctl = AppController(
        procs,
        events=events.append,
        notices=notices.append,
        clock=clock or Clock(),
        windows_dir=WINDIR,
        **kw,
    )
    return ctl, events, notices


def test_renamed_notepad_still_blocked_by_hash(tmp_path: Path) -> None:
    """F2-1: đổi tên notepad.exe → game.exe vẫn bị nhận diện đúng (file tạm, chặn theo SHA-256)."""
    notepad = _exe(tmp_path, "notepad.exe", b"MZ fake notepad body " * 100)
    game = tmp_path / "game.exe"
    shutil.copyfile(notepad, game)
    procs = FakeProcesses()
    proc = procs.start("game.exe", str(game))
    ctl, events, notices = _controller(procs)
    ctl.update_policy(
        _policy(block=[{"sha256": _sha(notepad), "reason": "Chưa đến giờ"}]), "Mẹ Lan", 7
    )

    report = ctl.scan()

    assert procs.killed == [proc.pid]
    assert [(n, v.matched_by) for n, v in report.blocked] == [("game.exe", "sha256")]
    assert [e["type"] for e in events] == ["blocked_app"]
    assert events[0]["subject"] == "game.exe" and events[0]["policy_id"] == 7
    assert notices == [AppBlockNotice("game.exe", "Chưa đến giờ", "Mẹ Lan", APP_RULE)]


def test_block_by_name_and_default_message(tmp_path: Path) -> None:
    """F2-1 + NT4: chặn theo tên; không có lý do riêng → câu mặc định + người đặt luật."""
    procs = FakeProcesses()
    procs.start("Game.EXE", str(_exe(tmp_path, "Game.EXE", b"x")))
    ctl, _events, notices = _controller(procs)
    ctl.update_policy(_policy(block=[{"name": "game.exe"}]), "Bố Minh", 1)
    ctl.scan()
    assert notices == [AppBlockNotice("game.exe", DEFAULT_BLOCK_MESSAGE, "Bố Minh", APP_RULE)]


def test_allow_rule_with_hash_is_not_fooled_by_renaming(tmp_path: Path) -> None:
    """F2-1: luật cho phép kèm SHA-256 chỉ khớp đúng tệp đó — đổi tên game thành tên được phép
    không lọt; luật chặn theo hash thắng luật cho phép theo tên."""
    calc = _exe(tmp_path, "calc.exe", b"calculator")
    game = _exe(tmp_path, "game.exe", b"a game")
    disguised = tmp_path / "sub"
    disguised.mkdir()
    shutil.copyfile(game, disguised / "calc.exe")
    rules = AppRules.from_policy(
        _policy(
            block=[{"sha256": _sha(game)}],
            allow=[{"name": "calc.exe", "sha256": _sha(calc)}, {"name": "paint.exe"}],
        ),
        "Mẹ",
    )
    assert rules.decide("calc.exe", _sha(calc)).action is AppAction.ALLOW
    assert rules.decide("calc.exe", _sha(game)).action is AppAction.BLOCK
    assert rules.decide("paint.exe", _sha(game)).matched_by == "sha256"  # hash > name
    assert rules.decide("notes.exe", "0" * 64).action is AppAction.ALLOW  # unknown → allowed


def test_block_rule_matches_name_or_hash() -> None:
    """F2-1: luật chặn có cả tên và hash khớp theo một trong hai (đổi tên hoặc bản cập nhật)."""
    sha = "a" * 64
    rules = AppRules.from_policy(_policy(block=[{"name": "game.exe", "sha256": sha}]), "Mẹ")
    assert rules.decide("renamed.exe", sha).matched_by == "sha256"
    assert rules.decide("game.exe", "b" * 64).matched_by == "name"


def test_group_budget_blocks_only_that_group(tmp_path: Path) -> None:
    """F1-6 + NT4: nhóm hết ngân sách → đóng app của nhóm, lý do + người đặt từ engine;
    app trong danh sách 'luôn được dùng' không bị đóng."""
    procs = FakeProcesses()
    mc = procs.start("minecraft.exe", str(_exe(tmp_path, "minecraft.exe", b"mc")))
    procs.start("word.exe", str(_exe(tmp_path, "word.exe", b"w")))
    procs.start("chess.exe", str(_exe(tmp_path, "chess.exe", b"c")))
    ctl, _events, notices = _controller(procs)
    groups = [
        {
            "id": "games",
            "budget_min": 45,
            "match": [{"name": "minecraft.exe"}, {"name": "chess.exe"}],
        }
    ]
    ctl.update_policy(_policy(groups=groups, allow=[{"name": "chess.exe"}]), "Mẹ Lan", 3)
    reason = Reason(GROUP_BUDGET, "Hôm nay nhóm “games” đã hết 45 phút.", "Mẹ Lan", "games")

    ctl.scan({"games": reason})

    assert procs.killed == [mc.pid]
    assert notices == [AppBlockNotice("minecraft.exe", reason.message, "Mẹ Lan", GROUP_BUDGET)]
    assert ctl.running_apps() == ["chess.exe", "word.exe"]


def test_app_start_stop_events_by_name_with_duration(tmp_path: Path) -> None:
    """F3-1: app_start khi tiến trình đầu tiên xuất hiện, app_stop + thời lượng khi cái cuối
    kết thúc;
    sự kiện chỉ có đúng các trường của F3-1, subject là tên tệp (không đường dẫn)."""
    clock = Clock()
    procs = FakeProcesses()
    exe = str(_exe(tmp_path, "paint.exe", b"p"))
    a = procs.start("paint.exe", exe, t=1.0)
    ctl, events, _ = _controller(procs, clock)
    ctl.update_policy(_policy(), "Mẹ", 2)
    ctl.scan()
    clock.t += 30
    b = procs.start("paint.exe", exe, t=2.0)
    procs.stop(a.pid)
    ctl.scan()
    clock.t += 90
    procs.stop(b.pid)
    report = ctl.scan()

    assert [(e["type"], e["subject"], e["duration_sec"]) for e in events] == [
        ("app_start", "paint.exe", 0),
        ("app_stop", "paint.exe", 120),
    ]
    assert report.stopped == [("paint.exe", 120)]
    for e in events:
        assert validate_event(e) == e
        assert "\\" not in e["subject"] and "/" not in e["subject"]


def test_relaunch_is_killed_every_time_but_explained_once_a_minute(tmp_path: Path) -> None:
    """F2-2/D-006: mở lại liên tục → lần nào cũng bị đóng, giải thích + blocked_app ≤ 1 lần/phút."""
    clock = Clock()
    procs = FakeProcesses()
    exe = str(_exe(tmp_path, "game.exe", b"g"))
    ctl, events, notices = _controller(procs, clock)
    ctl.update_policy(_policy(block=[{"name": "game.exe"}]), "Mẹ", 1)
    for i in range(3):
        procs.start("game.exe", exe, t=float(i))
        ctl.scan()
        clock.t += 10
    assert len(procs.killed) == 3
    assert len(notices) == 1 and [e["type"] for e in events] == ["blocked_app"]
    clock.t += 60
    procs.start("game.exe", exe, t=9.0)
    ctl.scan()
    assert len(notices) == 2


def test_paused_control_records_but_never_kills(tmp_path: Path) -> None:
    """F4-6/D-002: PH tạm nghỉ kiểm soát / mở khóa tại máy → không đóng app nào."""
    procs = FakeProcesses()
    procs.start("game.exe", str(_exe(tmp_path, "game.exe", b"g")))
    ctl, events, notices = _controller(procs)
    ctl.update_policy(_policy(block=[{"name": "game.exe"}]), "Mẹ", 1)
    ctl.scan(enforce=False)
    assert procs.killed == [] and notices == []
    assert [e["type"] for e in events] == ["app_start"]


def test_windows_components_services_and_agent_are_never_killed(tmp_path: Path) -> None:
    """NT6/M5: tiến trình Windows, công cụ trợ năng, session 0 (service) và chính agent
    không bị đóng
    dù PH lỡ chặn; game đổi tên thành explorer.exe ngoài thư mục Windows vẫn bị chặn."""
    procs = FakeProcesses()
    procs.start("explorer.exe", r"C:\Windows\explorer.exe")
    procs.start("osk.exe", r"C:\Windows\System32\osk.exe")
    procs.start("game.exe", r"C:\Games\game.exe", session_id=0)
    tray = procs.start("pythonw.exe", r"C:\agent\pythonw.exe")
    fake = procs.start("explorer.exe", str(_exe(tmp_path, "explorer.exe", b"game")))
    ctl, _, _ = _controller(procs, protected_pids=lambda: [tray.pid])
    ctl.update_policy(
        _policy(
            block=[{"name": n} for n in ("explorer.exe", "osk.exe", "game.exe", "pythonw.exe")]
        ),
        "Mẹ",
        1,
    )
    ctl.scan()
    assert procs.killed == [fake.pid]


def test_is_protected_needs_windows_location() -> None:
    """NT6: bảo vệ theo tên **và** vị trí trong thư mục Windows."""
    assert is_protected(ProcessInfo(1, 0, "dwm.exe", r"C:\Windows\System32\dwm.exe", 1), WINDIR)
    assert is_protected(ProcessInfo(1, 0, "dwm.exe", None, 1), WINDIR)
    assert not is_protected(ProcessInfo(1, 0, "dwm.exe", r"D:\Downloads\dwm.exe", 1), WINDIR)
    assert not is_protected(ProcessInfo(1, 0, "notepad.exe", r"C:\Windows\notepad.exe", 1), WINDIR)


def test_kill_failure_is_reported_and_still_explained(tmp_path: Path) -> None:
    """F2-2: không đóng được (vd quyền) → báo trong report, trẻ vẫn thấy giải thích."""
    procs = FakeProcesses(fail_kill=True)
    procs.start("game.exe", str(_exe(tmp_path, "game.exe", b"g")))
    ctl, _, notices = _controller(procs)
    ctl.update_policy(_policy(block=[{"name": "game.exe"}]), "Mẹ", 1)
    report = ctl.scan()
    assert report.kill_failed == ["game.exe"] and len(notices) == 1


def test_hash_cache_by_path_size_mtime(tmp_path: Path) -> None:
    """F2-1: băm một lần cho mỗi tệp; đổi nội dung (size/mtime) → băm lại."""
    exe = _exe(tmp_path, "a.exe", b"one")
    h = ExeHasher()
    first = h.sha256(str(exe))
    assert first == _sha(exe) and h.sha256(str(exe)) == first and h.computed == 1
    exe.write_bytes(b"two two")
    os.utime(exe, ns=(time.time_ns(), time.time_ns() + 10_000_000))
    assert h.sha256(str(exe)) == _sha(exe) and h.computed == 2
    assert h.sha256(str(tmp_path / "missing.exe")) is None
    assert ExeHasher(max_bytes=2).sha256(str(exe)) is None


def test_no_hashing_without_hash_rules(tmp_path: Path) -> None:
    """NT2/hiệu năng: luật chỉ theo tên → không đọc tệp thực thi;
    process đã nhận diện không băm lại."""
    procs = FakeProcesses()
    exe = _exe(tmp_path, "game.exe", b"g")
    procs.start("game.exe", str(exe))
    hasher = ExeHasher()
    ctl, _, _ = _controller(procs, hasher=hasher)
    ctl.update_policy(_policy(block=[{"name": "other.exe"}]), "Mẹ", 1)
    ctl.scan()
    assert hasher.computed == 0
    ctl.update_policy(_policy(block=[{"sha256": _sha(exe)}]), "Mẹ", 2)
    ctl.scan()
    ctl.scan()
    assert hasher.computed == 1 and len(procs.killed) == 1


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_real_process_renamed_copy_is_killed(tmp_path: Path) -> None:
    """F2-1/F2-2: tiến trình thật — bản sao PING.EXE đổi tên game.exe bị nhận diện
    theo hash và bị đóng."""
    source = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "PING.EXE"
    if not source.exists():
        pytest.skip("không có PING.EXE")
    game = tmp_path / "game.exe"
    shutil.copyfile(source, game)
    child = subprocess.Popen(  # noqa: S603 — fixed local copy of a Windows tool
        [str(game), "-n", "30", "127.0.0.1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        events: list[dict] = []
        ctl = AppController(PsutilProcesses(), events=events.append)
        ctl.update_policy(_policy(block=[{"sha256": _sha(source)}]), "Mẹ", 1)
        deadline = time.monotonic() + 10
        while child.poll() is None and time.monotonic() < deadline:
            ctl.scan()
            time.sleep(0.2)
        assert child.poll() is not None, "game.exe chưa bị đóng"
        assert any(e["type"] == "blocked_app" and e["subject"] == "game.exe" for e in events)
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
