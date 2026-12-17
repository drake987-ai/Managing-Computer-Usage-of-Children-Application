"""Agent WebSocket client with a scripted connection: auth, commands, ack, ping, reconnect (P-3)."""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest
from websockets.exceptions import ConnectionClosedError
from websockets.frames import Close

from sync.client import DeviceRevokedError
from sync.loop import Backoff
from sync.ws import CLOSE_AUTH, CommandSocket, ws_url


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


class FakeCreds:
    server_url = "https://192.0.2.10:8443"
    ca_pem = "pem"
    ca_pin = "pin"


class FakeApi:
    def __init__(self, refresh_error: Exception | None = None) -> None:
        self.credentials = FakeCreds()
        self.refreshes = 0
        self.refresh_error = refresh_error

    def access_token(self) -> str:
        return f"tok{self.refreshes}"

    def refresh(self) -> None:
        if self.refresh_error:
            raise self.refresh_error
        self.refreshes += 1


def closed(code: int) -> ConnectionClosedError:
    return ConnectionClosedError(Close(code, ""), None)


class FakeConn:
    """`script` items: str frame | Exception to raise | callable(clock) run before next recv."""

    def __init__(self, script: list[Any], stop: threading.Event, clock: Clock) -> None:
        self.script, self.stop, self.clock = list(script), stop, clock
        self.sent: list[dict[str, Any]] = []
        self.closed = False

    def send(self, data: str) -> None:
        self.sent.append(json.loads(data))

    def recv(self, timeout: float | None = None) -> str:
        while self.script and callable(self.script[0]) and not isinstance(self.script[0], str):
            self.script.pop(0)(self.clock)
        if not self.script:
            self.stop.set()
            raise TimeoutError
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> FakeConn:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class Harness:
    def __init__(self, scripts: list[list[Any]], api: FakeApi | None = None) -> None:
        self.stop = threading.Event()
        self.clock = Clock()
        self.api = api or FakeApi()
        self.conns: list[FakeConn] = []
        self.handled: list[dict[str, Any]] = []
        self.anchors: list[tuple[float, float]] = []
        self.connect_kwargs: dict[str, Any] = {}
        self._scripts = list(scripts)
        self.waits: list[float] = []
        self.sock = CommandSocket(
            self.api,  # type: ignore[arg-type]
            self.handled.append,
            on_server_time=lambda st, mono: self.anchors.append((st, mono)),
            ssl_context=object(),  # type: ignore[arg-type]
            connect=self._connect,
            backoff=Backoff(base=1.0, cap=30.0, rand=lambda: 0.5),
            monotonic=self.clock,
        )
        original_wait = self.stop.wait

        def wait(delay: float | None = None) -> bool:
            self.waits.append(delay)  # type: ignore[arg-type]
            return original_wait(0)

        self.stop.wait = wait  # type: ignore[method-assign]

    def _connect(self, url: str, **kwargs: Any) -> FakeConn:
        self.connect_kwargs = {"url": url, **kwargs}
        if not self._scripts:
            self.stop.set()
            raise OSError("no more connections")
        script = self._scripts.pop(0)
        if isinstance(script, BaseException):
            raise script
        conn = FakeConn(script, self.stop, self.clock)
        self.conns.append(conn)
        return conn


AUTH_OK = json.dumps({"type": "auth_ok", "server_time": 1765700000.0})


def cmd(cid: int, type_: str = "add_minutes", **args: Any) -> str:
    return json.dumps({"id": cid, "type": type_, "args": args})


def test_ws_url_requires_https() -> None:
    """F5-3: chỉ wss qua cùng server https đã pin."""
    assert ws_url("https://192.0.2.10:8443") == "wss://192.0.2.10:8443/api/v1/ws"
    with pytest.raises(ValueError):
        ws_url("http://192.0.2.10:8000")


def test_auth_then_commands_handled_once_and_acked() -> None:
    """P-3, F4-2: gửi auth trước; lệnh chạy 1 lần theo id, luôn ack; lệnh lạ bỏ qua."""
    h = Harness(
        [
            [
                AUTH_OK,
                cmd(17, minutes=15, set_by="Mẹ Lan"),
                cmd(17, minutes=15, set_by="Mẹ Lan"),  # re-sent: ack again, do not re-run
                json.dumps({"id": 18, "type": "format_disk", "args": {}}),
                json.dumps({"type": "ack_ok", "id": 17}),
            ]
        ]
    )
    h.sock.run(h.stop)
    sent = h.conns[0].sent
    assert sent[0] == {"type": "auth", "access_token": "tok0"}
    assert [c["id"] for c in h.handled] == [17]
    assert h.handled[0]["args"]["set_by"] == "Mẹ Lan"
    assert sent[1:] == [{"type": "ack", "id": 17}, {"type": "ack", "id": 17}]
    assert h.anchors and h.anchors[0][0] == 1765700000.0  # M6: auth_ok re-anchors time
    assert h.conns[0].closed


def test_connection_uses_pinned_tls_and_no_env_proxy() -> None:
    """F5-3: WS dùng SSL context đã pin, không đi qua proxy từ biến môi trường."""
    h = Harness([[AUTH_OK]])
    h.sock.run(h.stop)
    kw = h.connect_kwargs
    assert kw["url"] == "wss://192.0.2.10:8443/api/v1/ws"
    assert kw["proxy"] is None and kw["ssl"] is not None


def test_ping_every_20s_and_pong_reanchors() -> None:
    """P-3, M6: ping mỗi 20 s; pong mang server_time để neo giờ."""

    def later(clock: Clock) -> None:
        clock.t += 21

    pong = json.dumps({"type": "pong", "server_time": 1765700021.0})
    h = Harness([[AUTH_OK, later, TimeoutError(), pong]])
    h.sock.run(h.stop)
    assert {"type": "ping"} in h.conns[0].sent
    assert [a[0] for a in h.anchors] == [1765700000.0, 1765700021.0]


def test_4401_during_session_refreshes_and_reconnects_at_once() -> None:
    """P-3: token hết hạn khi đang mở (4401) → refresh rồi nối lại ngay, không chờ."""
    h = Harness([[AUTH_OK, closed(CLOSE_AUTH)], [AUTH_OK]])
    h.sock.run(h.stop)
    assert h.api.refreshes == 1
    assert h.conns[1].sent[0] == {"type": "auth", "access_token": "tok1"}
    assert h.waits == []


def test_4401_at_auth_backs_off_after_refresh() -> None:
    """P-3: bị từ chối ngay khi xác thực → refresh nhưng chờ backoff (không lặp dồn dập)."""
    h = Harness([[closed(CLOSE_AUTH)], [closed(CLOSE_AUTH)]])
    h.sock.run(h.stop)
    assert h.api.refreshes == 2
    assert h.waits[:2] == [1.0, 2.0]


def test_network_errors_back_off_1_2_4_up_to_30() -> None:
    """P-3: mất mạng → nối lại sau 1→2→4…≤30 s."""
    h = Harness([ConnectionRefusedError()] * 7)  # type: ignore[list-item]
    h.sock.run(h.stop)
    assert h.waits[:6] == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0]


def test_revoked_device_stops_client() -> None:
    """F5-4: máy bị gỡ (refresh trả device_revoked) → dừng hẳn, không nối lại."""
    api = FakeApi(refresh_error=DeviceRevokedError(401, "device_revoked"))
    h = Harness([[AUTH_OK, closed(CLOSE_AUTH)], [AUTH_OK]], api)
    h.sock.run(h.stop)
    assert h.sock.stopped == "device_revoked"
    assert len(h.conns) == 1


def test_failing_handler_still_acks() -> None:
    """P-3: lỗi khi xử lý một lệnh không làm rớt kết nối, lệnh vẫn được ack."""
    h = Harness([[AUTH_OK, cmd(5, "lock_now", set_by="Bố")]])

    def boom(_: Any) -> None:
        raise RuntimeError("enforcer chưa sẵn sàng")

    h.sock._on_command = boom
    h.sock.run(h.stop)
    assert {"type": "ack", "id": 5} in h.conns[0].sent


def test_shared_dedupe_with_heartbeat_path() -> None:
    """P-2/P-3: lệnh đã chạy qua heartbeat (cùng id) không chạy lại khi tới qua WS."""
    seen = {9}
    h = Harness([[AUTH_OK, cmd(9), cmd(10)]])
    h.sock._handled = lambda cid: cid not in seen and not seen.add(cid)  # type: ignore[func-returns-value]
    h.sock.run(h.stop)
    assert [c["id"] for c in h.handled] == [10]
    assert {"type": "ack", "id": 9} in h.conns[0].sent
