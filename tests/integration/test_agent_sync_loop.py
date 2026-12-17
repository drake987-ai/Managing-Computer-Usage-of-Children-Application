"""Agent sync loop against the real server app: heartbeat, policy fetch, event upload (P-2, P-4)."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter, refresh_limiter
from app.db.models import AuditLog, Event, Parent
from engine.timekeeper import Timekeeper
from storage import AgentStore, new_event
from sync.client import AgentClient, enroll
from sync.loop import Backoff, SyncLoop
from sync.policy import PolicyKeeper
from tests.integration.conftest import login
from winapi.machine import fingerprint

EMAIL = "nha.loop@lab.example"
GUID = "5C2E7B1A-3D4F-4A6B-8C9D-0E1F2A3B4C5D"


class FlakyHttp:
    """Wraps the test client: simulated outage, lost replies, a tampering middlebox."""

    def __init__(self, inner: TestClient) -> None:
        self.inner = inner
        self.offline = False
        self.lose_reply_for: set[str] = set()
        self.tamper_policy: Callable[[dict[str, Any]], None] | None = None

    def request(self, method: str, url: str, **kw: Any) -> httpx.Response:
        if self.offline:
            raise httpx.ConnectError("giả lập mất mạng")
        resp = self.inner.request(method, url, **kw)
        if url in self.lose_reply_for:
            raise httpx.ReadError("giả lập mất phản hồi")  # the server DID process it
        if self.tamper_policy and url == "/api/v1/policy" and resp.status_code == 200:
            doc = resp.json()
            self.tamper_policy(doc)
            return httpx.Response(200, json=doc)
        return resp

    def post(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("POST", url, **kw)

    def close(self) -> None:
        pass


class Clocks:
    def __init__(self) -> None:
        self.mono_t, self.wall_t = 1000.0, time.time()

    def mono(self) -> float:
        return self.mono_t

    def wall(self) -> float:
        return self.wall_t


@pytest.fixture(autouse=True)
def _reset_limiters() -> None:
    enroll_limiter.reset()
    refresh_limiter.reset()


@pytest.fixture
def family(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int]:
    make_parent(EMAIL)
    client.headers["X-CSRF-Token"] = login(client, EMAIL)
    r = client.post("/parent/children", json={"nickname": "Na", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    return client, r.json()["id"]


@pytest.fixture
def agent(
    family: tuple[TestClient, int], client: TestClient, tmp_path: Path
) -> Iterator[tuple[SyncLoop, FlakyHttp, AgentStore, Clocks]]:
    parent, child_id = family
    code = parent.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    http_client = TestClient(client.app, base_url="https://testserver")
    flaky = FlakyHttp(http_client)
    creds, info = enroll("https://testserver", code, "ca", "pin", fingerprint(GUID), flaky)
    store = AgentStore(tmp_path / "agent.db")
    clocks = Clocks()
    tk = Timekeeper(store, monotonic=clocks.mono, wall=clocks.wall)
    tk.on_server_time(info.server_time)
    api = AgentClient(creds, None, flaky, access_expires_in=info.access_expires_in)
    keeper = PolicyKeeper(store, creds.policy_verify_key, creds.child_id)
    handled: list[dict[str, Any]] = []
    loop = SyncLoop(
        api, store, keeper, tk, on_command=handled.append, monotonic=clocks.mono, wall=clocks.wall
    )
    loop.handled = handled  # type: ignore[attr-defined]
    yield loop, flaky, store, clocks
    store.close()
    http_client.close()


Agent = tuple[SyncLoop, FlakyHttp, AgentStore, Clocks]


def _events(n: int, subject: str = "notepad.exe", type_: str = "app_start") -> list[dict]:
    return [new_event(time.time() - 60 + i, type_, subject, 0, None) for i in range(n)]


def _count_events(db: Session) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(Event))


def test_first_sync_fetches_policy_anchors_time_and_uploads(agent: Agent, db: Session) -> None:
    """P-2, P-4, M6: heartbeat → tải policy v1 (đã kiểm chữ ký) → neo giờ → gửi event theo lô."""
    loop, _, store, _ = agent
    for e in _events(3):
        store.enqueue_event(e)
    assert loop.keeper.version == 0
    result = loop.sync_once()
    assert result.ok and result.error is None
    assert result.policy_version == 1 and loop.keeper.current is not None
    assert loop.timekeeper.synced and result.server_time == pytest.approx(time.time(), abs=5)
    assert result.events_sent == 3 and store.pending_count() == 0
    assert _count_events(db) == 3
    assert loop.sync_once().policy_version == 1  # no refetch when versions match


def test_outage_then_resync_without_duplicates(agent: Agent, db: Session) -> None:
    """P-4: mất mạng → event nằm trong queue; có mạng lại → gửi bù, không trùng."""
    loop, http, store, _ = agent
    http.offline = True
    for e in _events(4):
        store.enqueue_event(e)
    result = loop.sync_once()
    assert not result.ok and result.error == "ConnectError"
    assert store.pending_count() == 4
    http.offline = False
    assert loop.sync_once().events_sent == 4
    assert store.pending_count() == 0 and _count_events(db) == 4


def test_lost_reply_resend_is_deduplicated(agent: Agent, db: Session) -> None:
    """P-4: server đã nhận lô nhưng phản hồi bị mất → gửi lại, server khử trùng theo khóa."""
    loop, http, store, _ = agent
    for e in _events(3):
        store.enqueue_event(e)
    http.lose_reply_for = {"/api/v1/events"}
    assert not loop.sync_once().ok
    assert store.pending_count() == 3 and _count_events(db) == 3
    http.lose_reply_for = set()
    assert loop.sync_once().events_sent == 3
    assert store.pending_count() == 0 and _count_events(db) == 3


def test_tampered_policy_refused_last_good_kept(
    agent: Agent, family: tuple[TestClient, int]
) -> None:
    """F4-3: policy bị sửa trên đường truyền → từ chối, giữ v1; bản thật v2 thì nhận."""
    loop, http, _, _ = agent
    parent, child_id = family
    assert loop.sync_once().policy_version == 1
    body = parent.get(f"/parent/children/{child_id}/policy").json()["body"]
    body["quota"]["weekday_min"] = 30
    r = parent.post(f"/parent/children/{child_id}/policy", json=body)
    assert r.status_code == 201, r.text

    def more_time(doc: dict[str, Any]) -> None:
        doc["body"]["quota"]["weekday_min"] = 600

    http.tamper_policy = more_time
    result = loop.sync_once()
    assert result.ok and result.policy_rejected == "bad_signature"
    assert loop.keeper.version == 1
    assert loop.keeper.current is not None
    assert loop.keeper.current.body["quota"]["weekday_min"] == 90
    http.tamper_policy = None
    result = loop.sync_once()
    assert result.policy_rejected is None and result.policy_version == 2
    assert loop.keeper.current.body["quota"]["weekday_min"] == 30


def test_commands_from_heartbeat_handled_once_and_acked(
    agent: Agent, family: tuple[TestClient, int]
) -> None:
    """P-2/P-3: lệnh đi kèm heartbeat (khi WS hỏng) chạy đúng 1 lần rồi được ack."""
    loop, _, _, _ = agent
    parent, child_id = family
    r = parent.post(
        f"/parent/children/{child_id}/commands", json={"type": "add_minutes", "minutes": 15}
    )
    assert r.status_code == 201, r.text
    first = loop.sync_once()
    assert [c["type"] for c in first.commands] == ["add_minutes"]
    assert first.commands[0]["args"]["minutes"] == 15
    assert loop.sync_once().commands == []  # ack sent with this heartbeat
    assert loop.sync_once().commands == []
    assert len(loop.handled) == 1  # type: ignore[attr-defined]


def test_clock_tamper_reported_to_server_audit(agent: Agent, db: Session) -> None:
    """F1-5, D-005: agent phát hiện lùi đồng hồ → heartbeat báo → server ghi audit."""
    loop, _, _, clocks = agent
    loop.sync_once()
    clocks.wall_t -= 3 * 3600
    clocks.mono_t += 1
    assert loop.timekeeper.tick() is not None
    assert loop.sync_once().ok
    assert loop.timekeeper.tamper_report()[0]["detected"] is False  # cleared after delivery
    db.expire_all()
    actions = db.scalars(select(AuditLog.action)).all()
    assert "device.clock_tamper" in actions


def test_bad_event_does_not_block_the_queue(agent: Agent, db: Session) -> None:
    """P-4: một event server từ chối (422) bị bỏ, các event còn lại vẫn lên."""
    loop, _, store, _ = agent
    for e in _events(2):
        store.enqueue_event(e)
    store.enqueue_event(_events(1, subject="khong-phai-exe")[0])
    result = loop.sync_once()
    assert result.events_sent == 2 and result.events_dropped == 1
    assert store.pending_count() == 0 and _count_events(db) == 2


def test_revoked_device_stops_the_loop(agent: Agent, family: tuple[TestClient, int]) -> None:
    """F5-4: phụ huynh gỡ máy → vòng đồng bộ dừng hẳn (không thử lại vô hạn)."""
    loop, _, _, _ = agent
    parent, _ = family
    parent.delete(f"/parent/devices/{loop.api.credentials.device_id}")
    result = loop.sync_once()
    assert not result.ok and result.error == "device_revoked"
    assert loop.stopped is not None

    class Stop:
        waits = 0

        def is_set(self) -> bool:
            return False

        def wait(self, _: float) -> bool:
            self.waits += 1
            return False

    stop = Stop()
    loop.run(stop)  # type: ignore[arg-type]
    assert stop.waits == 0


def test_run_uses_backoff_when_offline_then_interval(agent: Agent) -> None:
    """P-2: lỗi mạng → chờ lùi dần 5→10→20 s; thành công → về chu kỳ 60 s."""
    loop, http, _, _ = agent
    loop.backoff = Backoff(rand=lambda: 0.5)  # no jitter
    http.offline = True
    delays: list[float] = []

    class Stop:
        def is_set(self) -> bool:
            return len(delays) >= 5

        def wait(self, delay: float) -> bool:
            delays.append(delay)
            if len(delays) == 3:
                http.offline = False
            return False

    loop.run(Stop())  # type: ignore[arg-type]
    assert delays == [5.0, 10.0, 20.0, 60.0, 60.0]


def test_backoff_caps_and_resets() -> None:
    """P-2: backoff có trần 5 phút và jitter ±20 %."""
    b = Backoff(rand=lambda: 0.5)
    assert [b.next_delay() for _ in range(9)][-3:] == [300.0, 300.0, 300.0]
    b.reset()
    assert b.next_delay() == 5.0
    assert Backoff(rand=lambda: 1.0).next_delay() == pytest.approx(6.0)
    assert Backoff(rand=lambda: 0.0).next_delay() == pytest.approx(4.0)


def test_successful_heartbeat_ends_offline_and_local_unlock(agent: Agent) -> None:
    """P-5/D-002: heartbeat thành công → cập nhật lần liên lạc, kết thúc mở khóa tại máy."""
    from engine.offline import LocalUnlock

    loop, http, store, _ = agent
    unlock = LocalUnlock(store, lambda: loop.keeper.current)
    loop._on_contact = unlock.on_server_contact
    store.update_agent_state(last_contact=1.0, local_unlock_until=time.time() + 3600)
    http.offline = True
    loop.sync_once()
    assert store.agent_state().last_contact == 1.0  # still offline
    http.offline = False
    assert loop.sync_once().ok
    state = store.agent_state()
    assert state.local_unlock_until is None
    assert state.last_contact == pytest.approx(loop.timekeeper.now(), abs=5)
