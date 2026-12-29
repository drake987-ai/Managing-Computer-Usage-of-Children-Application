"""D-004: IPC service ↔ tray — HTTP 127.0.0.1 + token, `/state`, `/today`, `/tray/heartbeat`,
`/request`, `/uninstall`; `HttpServiceClient` của tray."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from enforcer.apps import AppBlockNotice
from service.host import ENV_IPC_PORT, build_host
from service.ipc import (
    IPC_FILE,
    IpcServer,
    IpcViews,
    TrayLink,
    child_view_linker,
    clean_app_name,
    read_ipc_file,
)
from service.runtime import CommandNotice
from service.uninstall import UninstallCheck
from storage import AgentStore
from storage.paths import ENV_DATA_DIR
from tests.unit.test_agent_runtime import Rig, make_policy
from tests.unit.test_agent_service_host import _fakes
from tray_ui.http_client import HttpServiceClient, ServiceUnavailableError
from tray_ui.models import WarningStage


class PushList(list):
    def __init__(self, link: TrayLink) -> None:
        super().__init__()
        self.link = link

    def append(self, item: Any) -> None:
        super().append(item)
        self.link.push(item)


class Mono:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def store(tmp_path: Path) -> Iterator[AgentStore]:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


class Setup:
    def __init__(self, store: AgentStore, tmp_path: Path, policy: Any = None) -> None:
        self.mono = Mono()
        self.link = TrayLink(monotonic=self.mono)
        self.rig = Rig(store, policy)
        self.rig.notices = PushList(self.link)
        self.rig.runtime = self.rig.build()
        self.views = IpcViews(self.rig.runtime, self.link)
        self.rig.runtime.foreground_group = self.views.foreground_group
        self.sent: list[dict[str, Any]] = []
        self.offline = False
        self.passwords: list[str] = []
        self.links = 0
        self.server = IpcServer(
            self.views,
            send_request=self.send,
            uninstall=self.uninstall,
            child_view_link=self.week_link,
            clock=lambda: 1.0,
        )
        self.server.write_file(tmp_path)
        self.server.start()
        self.http = httpx.Client(
            base_url=f"http://127.0.0.1:{self.server.port}",
            headers={"Authorization": f"Bearer {self.server.token}"},
            trust_env=False,
        )

    def send(self, payload: dict[str, Any]) -> int:
        if self.offline:
            raise httpx.ConnectError("down")
        self.sent.append(payload)
        return 70 + len(self.sent)

    def week_link(self) -> dict[str, Any]:
        if self.offline:
            raise httpx.ConnectError("down")
        self.links += 1
        return {"url": f"https://lab.example:8443/cv/{'t' * 40}{self.links}", "ttl_seconds": 300}

    def uninstall(self, password: str) -> UninstallCheck:
        self.passwords.append(password)
        if password == "dung-mat-khau-1":
            return UninstallCheck(True, "ok", "Mật khẩu đúng. Đang gỡ ứng dụng.", "server")
        return UninstallCheck(False, "wrong_password", "Mật khẩu chưa đúng. Còn 4 lần thử.")

    def close(self) -> None:
        self.http.close()
        self.server.stop()


@pytest.fixture
def ipc(store: AgentStore, tmp_path: Path) -> Iterator[Setup]:
    s = Setup(store, tmp_path)
    yield s
    s.close()


def test_ipc_requires_token_loopback_host_and_no_browser_origin(ipc: Setup) -> None:
    """F5-7, D-004: thiếu/sai token → 401; Host lạ (DNS rebinding) hay có Origin (trang web) →
    403."""
    base = f"http://127.0.0.1:{ipc.server.port}"
    with httpx.Client(trust_env=False) as raw:
        assert raw.get(f"{base}/state").status_code == 401
        bad = raw.get(f"{base}/state", headers={"Authorization": "Bearer sai"})
        assert bad.status_code == 401
    assert ipc.http.get("/state", headers={"Host": "evil.test"}).status_code == 403
    assert ipc.http.get("/state", headers={"Origin": "http://evil.test"}).status_code == 403
    assert ipc.http.get("/khong-co").status_code == 404
    assert ipc.http.get("/state").status_code == 200
    assert ipc.server._httpd.server_address[0] == "127.0.0.1"


def test_ipc_file_holds_port_and_token_and_is_removed_on_stop(
    store: AgentStore, tmp_path: Path
) -> None:
    """F5-7, D-004: ipc.json = {port, token}; service dừng → xóa file (tray biết service không
    chạy)."""
    s = Setup(store, tmp_path)
    assert read_ipc_file(tmp_path) == (s.server.port, s.server.token)
    assert len(s.server.token) >= 40  # 32 random bytes, urlsafe
    s.close()
    assert not (tmp_path / IPC_FILE).exists()


def test_state_shows_lock_reason_who_set_it_and_new_notices(ipc: Setup) -> None:
    """NT4 + F1-4: /state có lý do khóa + người đặt; thông báo mới (cảnh báo, khóa) đến tray đúng
    một lần nhờ `after=<seq>`."""
    st = ipc.http.get("/state").json()
    assert st["enrolled"] and st["policy_version"] == 1 and st["remaining_sec"] is None
    ipc.rig.run(241)  # 3' quota + 60 s grace
    st = ipc.http.get("/state").json()
    assert st["lock"] is True
    assert st["lock_reason"]["set_by"] == "Mẹ Lan" and st["lock_reason"]["message"]
    kinds = [n["kind"] for n in st["notices"]]
    assert "warning" in kinds and "lock" in kinds
    again = ipc.http.get(f"/state?after={st['notice_seq']}").json()
    assert again["notices"] == []


def test_state_reports_grace_and_offline(ipc: Setup) -> None:
    """F1-4: trong 60 s ân hạn tray thấy thời gian còn lại; chưa liên lạc server → offline."""
    ipc.rig.run(185)
    st = ipc.http.get("/state").json()
    assert st["lock"] is False and st["grace"] and 0 < st["grace"][0]["ends_in_sec"] <= 60
    assert st["offline"] is True and st["last_contact_ago_sec"] is None


def test_today_has_usage_groups_and_schedule(store: AgentStore, tmp_path: Path) -> None:
    """F3-3, D-009: tray chỉ xem dữ liệu hôm nay — đã dùng, ngân sách nhóm, lịch 48 ô."""
    policy = make_policy(
        app_groups=[{"id": "games", "budget_min": 45, "match": [{"name": "game.exe"}]}]
    )
    s = Setup(store, tmp_path, policy)
    try:
        s.rig.run(60)
        td = s.http.get("/today").json()
        assert td["day"] == "2026-12-17" and 59 <= td["used_sec"] <= 61
        assert td["limit_sec"] == 180 and td["bonus_sec"] == 0
        assert td["groups"] == [{"id": "games", "used_sec": 0.0, "budget_min": 45}]
        assert len(td["schedule"]) == 48 and td["slot"] == 20  # 10:00
    finally:
        s.close()


def test_heartbeat_foreground_app_counts_toward_its_group(
    store: AgentStore, tmp_path: Path
) -> None:
    """F1-6 + D-024: tray báo tên tệp ứng dụng đang dùng → service tính vào nhóm (games)."""
    policy = make_policy(
        quota={"weekday_min": 90, "weekend_min": 90},
        app_groups=[{"id": "games", "budget_min": 45, "match": [{"name": "game.exe"}]}],
    )
    s = Setup(store, tmp_path, policy)
    try:
        beat = {"idle_sec": 0, "foreground": "C:\\Games\\Game.exe"}  # a path is refused
        assert s.http.post("/tray/heartbeat", json=beat).json() == {"ok": True}
        assert s.link.foreground_app() is None
        s.http.post("/tray/heartbeat", json={"idle_sec": 0, "foreground": "Game.EXE"})
        s.rig.run(30)
        assert 29 <= store.usage("2026-12-17").get("games", 0) <= 31
    finally:
        s.close()


def test_heartbeat_idle_cross_check_and_staleness(ipc: Setup) -> None:
    """F1-3, D-024: tray không thể báo idle tăng nhanh hơn thời gian trôi (né đếm giờ); tray im lặng
    > 15 s → idle không rõ → vẫn tính giờ."""
    link, mono = ipc.link, ipc.mono
    ipc.http.post("/tray/heartbeat", json={"idle_sec": 3600, "foreground": None})
    assert link.idle_sec() == 3.0  # first claim capped
    mono.t += 5
    link.heartbeat(400, None)
    assert link.idle_sec() == pytest.approx(11.0)
    mono.t += 5
    link.heartbeat(2, None)  # real input → smaller is always accepted
    assert link.idle_sec() == 2
    assert link.beat_age() == 0
    mono.t += 16
    assert link.idle_sec() is None and link.foreground_app() is None


@pytest.mark.parametrize(
    "body",
    [
        {"idle_sec": -1},
        {"idle_sec": True},
        {"idle_sec": "5"},
        {"idle_sec": 1, "title": "Bài tập.docx - Word"},  # NT2: no window titles
        [1, 2],
    ],
)
def test_heartbeat_rejects_bad_bodies(ipc: Setup, body: Any) -> None:
    """NT2/D-004: chỉ nhận idle_sec + foreground; trường lạ (tiêu đề cửa sổ) → 422."""
    assert ipc.http.post("/tray/heartbeat", json=body).status_code == 422


def test_body_limits(ipc: Setup) -> None:
    """F5-7, D-004: thân JSON ≤ 4 KB, đúng Content-Type."""
    big = ipc.http.post(
        "/tray/heartbeat",
        content=b"{" + b" " * 5000 + b"}",
        headers={"Content-Type": "application/json"},
    )
    assert big.status_code == 413
    form = ipc.http.post(
        "/tray/heartbeat",
        content=b"idle_sec=1",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert form.status_code == 415
    bad = ipc.http.post(
        "/tray/heartbeat", content=b"{nope", headers={"Content-Type": "application/json"}
    )
    assert bad.status_code == 400


def test_request_more_time_is_forwarded_without_minutes_or_text(ipc: Setup) -> None:
    """NT3 + D-007/D-016: trẻ chỉ xin (mã lý do), không chọn số phút, không ô chữ tự do."""
    r = ipc.http.post(
        "/request", json={"kind": "more_time", "subject": "x", "reason_code": "homework"}
    )
    assert r.status_code == 201 and r.json()["id"] == 71 and r.json()["status"] == "pending"
    assert ipc.sent == [{"kind": "more_time", "subject": None, "reason_code": "homework"}]
    for body in (
        {"kind": "more_time", "reason_code": "homework", "minutes": 30},
        {"kind": "more_time", "reason_code": "homework", "note": "cho con chơi"},
        {"kind": "more_time", "reason_code": "vi_em_thich"},
        {"kind": "unlock_all", "reason_code": "other"},
    ):
        assert ipc.http.post("/request", json=body).status_code == 422
    td = ipc.http.get("/today").json()
    assert [q["id"] for q in td["requests"]] == [71]


def test_wrong_block_only_for_subjects_really_blocked(ipc: Setup) -> None:
    """D-007/NT3: báo chặn nhầm chỉ với ứng dụng/trang vừa bị chặn (không nhập tùy ý)."""
    body = {"kind": "wrong_block", "subject": "game.exe", "reason_code": "homework"}
    r = ipc.http.post("/request", json=body)
    assert r.status_code == 422 and r.json()["error"] == "unknown_subject"
    ipc.link.push(AppBlockNotice("game.exe", "Bố mẹ chặn ứng dụng này", "Mẹ Lan", "app_rule"))
    assert ipc.http.get("/today").json()["recent_blocked"] == ["game.exe"]
    assert ipc.http.post("/request", json=body).status_code == 201
    assert ipc.sent[-1] == body


def test_request_offline_says_try_again_and_answer_updates_status(ipc: Setup) -> None:
    """NT3: mất mạng → báo trẻ thử lại (không mất im lặng); PH trả lời → trạng thái cập nhật."""
    ipc.offline = True
    r = ipc.http.post("/request", json={"kind": "more_time", "reason_code": "almost_done"})
    assert r.status_code == 503 and "thử lại" in r.json()["message"]
    ipc.offline = False
    rid = ipc.http.post("/request", json={"kind": "more_time", "reason_code": "almost_done"})
    rid = rid.json()["id"]
    ipc.link.push(
        CommandNotice("request_answered", {"request_id": rid, "status": "approved", "minutes": 15})
    )
    req = ipc.http.get("/today").json()["requests"][0]
    assert (req["status"], req["minutes"]) == ("approved", 15)


def test_uninstall_goes_through_the_service_guard(ipc: Setup) -> None:
    """F4-5/D-015: tray chỉ chuyển mật khẩu; service (UninstallGuard) xác thực."""
    bad = ipc.http.post("/uninstall", json={"password": "sai"}).json()
    assert bad == {"ok": False, "code": "wrong_password", "message": bad["message"]}
    ok = ipc.http.post("/uninstall", json={"password": "dung-mat-khau-1"}).json()
    assert ok["ok"] is True
    assert ipc.http.post("/uninstall", json={"password": "x", "y": 1}).status_code == 422


def test_child_view_link_route_offline_and_body(ipc: Setup) -> None:
    """NT5, D-009: tray xin link "Xem cả tuần" qua service; mất mạng → 503 + câu cho trẻ;
    thân lạ → 422."""
    r = ipc.http.post("/child-view-link", json={})
    assert r.status_code == 200 and r.json()["url"].startswith("https://lab.example:8443/cv/")
    assert ipc.http.post("/child-view-link", json={"child_id": 2}).status_code == 422
    ipc.offline = True
    off = ipc.http.post("/child-view-link", json={})
    assert off.status_code == 503 and "thử lại" in off.json()["message"]


class FakeApi:
    def __init__(self, reply: dict[str, Any]) -> None:
        self.reply = reply
        self.calls: list[tuple[str, str]] = []
        self.credentials = type("C", (), {"server_url": "https://10.0.0.5:8443"})()

    def request(self, method: str, path: str, json: Any = None) -> dict[str, Any]:
        self.calls.append((method, path))
        return self.reply


def test_child_view_linker_joins_pinned_server_and_rejects_other_paths() -> None:
    """NT5, D-009: URL = server đã ghim + `/cv/<token>`; server trả path lạ (trang khác) → từ
    chối."""
    token = "Ab_-" * 11
    api = FakeApi({"path": f"/cv/{token}", "ttl_seconds": 300})
    assert child_view_linker(api)() == {
        "url": f"https://10.0.0.5:8443/cv/{token}",
        "ttl_seconds": 300,
    }
    assert api.calls == [("POST", "/api/v1/child-view-link")]
    for bad in (
        "https://evil.test/cv/" + token,
        "//evil.test/cv/" + token,
        "/cv/../login",
        "/cv/" + token + "?next=https://evil.test",
        "/child-view",
        "/cv/short",
        "",
    ):
        with pytest.raises(ValueError):
            child_view_linker(FakeApi({"path": bad}))()


def test_unknown_notice_is_dropped_and_app_names_are_cleaned() -> None:
    """NT2: chỉ tên tệp .exe, không đường dẫn; thông báo lạ không lọt sang tray."""
    link = TrayLink()
    link.push(object())
    assert link.notices_after(0) == ([], 0)
    assert clean_app_name(" Zalo.EXE ") == "zalo.exe"
    for bad in ("C:\\x\\a.exe", "a.txt", "", None, 5, "a" * 200 + ".exe", "a\nb.exe"):
        assert clean_app_name(bad) is None


# --- tray side -------------------------------------------------------------------------------


def test_http_client_snapshot_requests_and_uninstall(ipc: Setup, tmp_path: Path) -> None:
    """D-004/D-014: HttpServiceClient hiện thực ServiceClient trên IPC thật — trạng thái khóa có
    lý do + người đặt (NT4), thông báo chặn, xin thêm giờ, gỡ cài đặt qua service."""
    client = HttpServiceClient(tmp_path)
    try:
        ipc.rig.run(1)
        snap = client.get_snapshot()
        assert not snap.is_locked and snap.parent_name == "Mẹ Lan" and snap.offline_mode
        assert len(snap.today_schedule_slots) == 48 and snap.quota_total_min == 3
        ipc.rig.run(241)
        snap = client.get_snapshot()
        assert snap.is_locked and snap.lock_owner == "Mẹ Lan" and snap.lock_reason
        assert snap.warning_stage is WarningStage.LOCKED
        assert any(n["kind"] == "lock" for n in client.notices)
        ipc.link.push(AppBlockNotice("game.exe", "Ứng dụng bị chặn", "Bố Minh", "app_rule"))
        snap = client.get_snapshot()
        assert snap.latest_block is not None and snap.latest_block.rule_owner == "Bố Minh"
        assert snap.latest_block.policy_id == snap.policy_version > 0  # not "#0"
        client.dismiss_block_notice()
        assert client.get_snapshot().latest_block is None
        item = client.submit_more_time("homework")
        assert item.kind == "more_time" and item.status == "pending"
        assert client.submit_wrong_block("Game.exe", "wrong_block").subject == "game.exe"
        with pytest.raises(ValueError):
            client.submit_more_time("xin-them")
        assert client.request_uninstall("sai") == (False, "Mật khẩu chưa đúng. Còn 4 lần thử.")
        client.heartbeat(1.0, "game.exe")
        assert ipc.link.foreground_app() == "game.exe"
    finally:
        client.close()


def test_http_client_reconnects_after_service_restart(store: AgentStore, tmp_path: Path) -> None:
    """M5: service khởi động lại (cổng + token mới) → tray đọc lại ipc.json; service tắt → báo
    lỗi thân thiện, không treo."""
    s1 = Setup(store, tmp_path)
    client = HttpServiceClient(tmp_path)
    try:
        assert client.state()["enrolled"]
        s1.close()
        with pytest.raises(ServiceUnavailableError):
            client.state()
        s2 = Setup(store, tmp_path)
        try:
            assert client.state()["enrolled"]
        finally:
            s2.close()
    finally:
        client.close()


def test_http_client_offline_request_raises_friendly_error(ipc: Setup, tmp_path: Path) -> None:
    """NT3: gửi yêu cầu khi mất mạng → lỗi có câu tiếng Việt cho trẻ."""
    ipc.offline = True
    client = HttpServiceClient(tmp_path)
    try:
        with pytest.raises(ServiceUnavailableError, match="thử lại"):
            client.submit_more_time("homework")
    finally:
        client.close()


def test_http_client_week_view_url(ipc: Setup, tmp_path: Path) -> None:
    """NT5, D-009: nút "Xem cả tuần" → link mới mỗi lần bấm (link dùng 1 lần); mất mạng → câu dễ
    hiểu."""
    client = HttpServiceClient(tmp_path)
    try:
        first, second = client.week_view_url(), client.week_view_url()
        assert first and first.startswith("https://") and "/cv/" in first and first != second
        ipc.offline = True
        with pytest.raises(ServiceUnavailableError, match="thử lại"):
            client.week_view_url()
    finally:
        client.close()


def test_host_serves_ipc_and_cleans_up(tmp_path: Path) -> None:
    """NT1, D-004: service (chưa ghép đôi) vẫn mở IPC cho tray; yêu cầu → 503 (chưa có bố mẹ)."""
    env = {ENV_DATA_DIR: str(tmp_path), ENV_IPC_PORT: "0"}
    host = build_host(env, winapi=_fakes())
    host.start()
    try:
        port, token = read_ipc_file(tmp_path)
        data = json.loads((tmp_path / IPC_FILE).read_text(encoding="utf-8"))
        assert set(data) == {"port", "token"}
        client = HttpServiceClient(tmp_path)
        try:
            assert client.state()["enrolled"] is False
            with pytest.raises(ServiceUnavailableError, match="chưa kết nối"):
                client.submit_more_time("homework")
            assert client.request_uninstall("abc")[0] is False
            with pytest.raises(ServiceUnavailableError, match="Chưa kết nối"):
                client.week_view_url()  # D-009: no server yet → plain words, no page
        finally:
            client.close()
        assert host.runtime.foreground_group is not None
    finally:
        host.stop()
    assert not (tmp_path / IPC_FILE).exists()


def test_tray_send_heartbeat_reports_idle_and_foreground(
    ipc: Setup, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F5-9 + D-024: tray đọc idle + tên tệp ứng dụng phía trước trong phiên của trẻ rồi báo
    service; service tắt → trả False (không làm treo tray)."""
    import winapi.activity as act

    monkeypatch.setattr(act, "last_input_idle_sec", lambda: 2.0)
    monkeypatch.setattr(act, "foreground_app_name", lambda: "scratch.exe")
    client = HttpServiceClient(tmp_path)
    try:
        assert client.send_heartbeat() is True
        assert ipc.link.foreground_app() == "scratch.exe" and ipc.link.idle_sec() == 2.0
        assert ipc.link.beat_age() is not None
    finally:
        client.close()
    assert HttpServiceClient(tmp_path / "khong-co").send_heartbeat() is False


def test_reason_codes_match_tray_and_server() -> None:
    """NT3, D-007: mã lý do của service = tray = server (một danh sách)."""
    from app.db.models import REASON_CODES as SERVER
    from service.ipc import REASON_CODES as SERVICE
    from tray_ui.models import REASON_CODES as TRAY

    assert tuple(SERVICE) == tuple(TRAY) == tuple(SERVER)


def test_request_sender_records_unlock_request_event_once(store: AgentStore) -> None:
    """NT3/F3-1: yêu cầu mới → event `unlock_request` (subject = loại); gửi trùng → không thêm."""
    from service.ipc import request_sender

    replies = iter([{"request_id": 9, "created": True}, {"request_id": 9, "created": False}])

    class Api:
        def request(self, method: str, path: str, json: Any = None) -> Any:
            assert (method, path) == ("POST", "/api/v1/requests")
            return next(replies)

    send = request_sender(Api(), store, lambda: make_policy(), lambda: 1_765_000_000.0)
    payload = {"kind": "more_time", "subject": None, "reason_code": "homework"}
    assert send(payload) == 9 and send(payload) == 9
    events = store.pending_events(10)
    assert [(e["type"], e["subject"]) for e in events] == [("unlock_request", "more_time")]


def test_add_minutes_records_override_granted(store: AgentStore) -> None:
    """F4-2/NT3: PH cho thêm 30' → event `override_granted` (subject add_minutes, 1800 s)."""
    rig = Rig(store)
    rig.runtime.on_command({"id": 1, "type": "add_minutes", "args": {"minutes": 30}})
    ev = [e for e in store.pending_events(10) if e["type"] == "override_granted"]
    assert [(e["subject"], e["duration_sec"]) for e in ev] == [("add_minutes", 1800)]


def test_parent_answer_reaches_the_tray_as_text_and_toast(ipc: Setup, tmp_path: Path) -> None:
    """NT3: mọi yêu cầu có phản hồi — tray hiện lời PH (số phút, lời nhắn) và thông báo một lần."""
    client = HttpServiceClient(tmp_path)
    try:
        item = client.submit_more_time("homework")
        ipc.link.push(
            CommandNotice(
                "request_answered",
                {
                    "request_id": item.id,
                    "status": "approved",
                    "minutes": 15,
                    "set_by": "Mẹ Lan",
                    "response": "Nhớ nghỉ mắt nhé",
                },
            )
        )
        snap = client.get_snapshot()
        req = snap.requests[0]
        assert req.status == "approved" and "15 phút" in req.response
        assert "Nhớ nghỉ mắt nhé" in req.response
        toasts = client.take_answers()
        assert toasts == [("Mẹ Lan cho em thêm 15 phút!", "Mẹ Lan nhắn: “Nhớ nghỉ mắt nhé”")]
        assert client.take_answers() == []
    finally:
        client.close()


def test_answer_text_for_denied_and_wrong_block() -> None:
    """NT3: câu ngắn, thân thiện cho trẻ khi bị từ chối / báo chặn nhầm được xem."""
    from tray_ui.models import answer_text

    assert answer_text("denied", None, None, None)[0] == "Bố mẹ chưa đồng ý lần này"
    assert "chặn nhầm" in answer_text("approved", None, None, "Bố", "wrong_block")[0]
