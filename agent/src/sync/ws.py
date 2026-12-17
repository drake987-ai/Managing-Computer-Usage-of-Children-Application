"""WebSocket client for urgent parent commands (P-3, F4-2, F3-4).

`wss://<server>/api/v1/ws` over the same pinned TLS as HTTPS (only the lab CA is trusted, no
proxy from the environment). Per connection:

1. send `{"type": "auth", "access_token": …}` (refreshed first if close to expiry);
2. `auth_ok` carries `server_time` → re-anchor the timekeeper (M6); the server then sends every
   command not yet acknowledged;
3. each command `{"id", "type", "args"}` with a known type is handled **once per id** (the same
   id may also arrive in a heartbeat — `command_handled` is shared with `SyncLoop`) and always
   acknowledged with `{"type": "ack", "id"}`;
4. a `ping` every 20 s keeps NATs open; `pong` re-anchors the clock too.

Closing: `4401` (token expired / device removed) → refresh the token and reconnect at once;
a dead device or refresh token stops the client (`stopped`). Any other failure → reconnect with
backoff 1 → 2 → 4 … ≤ 30 s. Commands that cannot be delivered here still come with the next
heartbeat, so the WebSocket only makes them fast (target: < 5 s from the dashboard click).
"""

from __future__ import annotations

import json
import logging
import ssl
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI
from websockets.sync.client import connect as ws_connect

from sync.client import AgentClient, ApiError, DeviceRevokedError, ReenrollRequiredError
from sync.loop import Backoff
from sync.tls import pinned_ssl_context

log = logging.getLogger(__name__)

WS_PATH = "/api/v1/ws"
PING_INTERVAL_SEC = 20.0
POLL_SEC = 0.5  # how often the receive loop checks `stop`
CLOSE_AUTH = 4401
COMMAND_TYPES = frozenset(
    {"lock_now", "unlock", "add_minutes", "purge_data", "policy_updated", "request_answered"}
)


def ws_url(server_url: str) -> str:
    parts = urlsplit(server_url)
    if parts.scheme != "https":
        raise ValueError("server phải dùng https (F5-3)")
    return urlunsplit(("wss", parts.netloc, WS_PATH, "", ""))


class CommandSocket:
    def __init__(
        self,
        api: AgentClient,
        on_command: Callable[[Mapping[str, Any]], None],
        *,
        command_handled: Callable[[int], bool] | None = None,
        on_server_time: Callable[[float, float], object] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        connect: Callable[..., Any] = ws_connect,
        backoff: Backoff | None = None,
        ping_interval: float = PING_INTERVAL_SEC,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.api = api
        self._on_command = on_command
        self._handled = command_handled or self._local_handled
        self._on_server_time = on_server_time
        self._ssl = ssl_context
        self._connect = connect
        self.backoff = backoff or Backoff(base=1.0, cap=30.0)
        self.ping_interval = ping_interval
        self._mono = monotonic
        self._seen: deque[int] = deque(maxlen=500)
        self.connected = threading.Event()  # set while authenticated (for tests / tray status)
        self.stopped: str | None = None  # error code once the device can no longer sync
        self._authed = False  # last connection got past auth_ok

    def _local_handled(self, command_id: int) -> bool:
        if command_id in self._seen:
            return False
        self._seen.append(command_id)
        return True

    # -- one connection -----------------------------------------------------------------
    def _open(self) -> Any:
        creds = self.api.credentials
        ctx = self._ssl or pinned_ssl_context(creds.ca_pem, creds.ca_pin)
        return self._connect(
            ws_url(creds.server_url),
            ssl=ctx,
            proxy=None,  # like trust_env=False for HTTPS: never route via an env proxy
            open_timeout=10,
            ping_interval=None,  # application-level ping/pong below (carries server_time)
            max_size=64 * 1024,
        )

    def _anchor(self, frame: Mapping[str, Any], sent_at: float) -> None:
        server_time = frame.get("server_time")
        if self._on_server_time is not None and isinstance(server_time, int | float):
            self._on_server_time(float(server_time), (sent_at + self._mono()) / 2)

    def run_once(self, stop: threading.Event) -> int | None:
        """One connection until it closes or `stop` is set. Returns the close code (if any)."""
        self._authed = False
        with self._open() as conn:  # closes the socket on every exit path
            try:
                return self._session(conn, stop)
            except ConnectionClosed as exc:
                return exc.rcvd.code if exc.rcvd is not None else None
            finally:
                self.connected.clear()

    def _session(self, conn: Any, stop: threading.Event) -> int | None:
        sent_at = self._mono()
        conn.send(json.dumps({"type": "auth", "access_token": self.api.access_token()}))
        first = json.loads(conn.recv(timeout=10))
        if not isinstance(first, dict) or first.get("type") != "auth_ok":
            return None
        self._anchor(first, sent_at)
        self._authed = True
        self.connected.set()
        self.backoff.reset()
        last_ping = self._mono()
        ping_sent_at: float | None = None
        while not stop.is_set():
            if self._mono() - last_ping >= self.ping_interval:
                ping_sent_at = last_ping = self._mono()
                conn.send(json.dumps({"type": "ping"}))
            try:
                raw = conn.recv(timeout=POLL_SEC)
            except TimeoutError:
                continue
            frame = json.loads(raw)
            if not isinstance(frame, dict):
                continue
            kind = frame.get("type")
            if kind == "pong" and ping_sent_at is not None:
                self._anchor(frame, ping_sent_at)
            elif kind in COMMAND_TYPES and isinstance(frame.get("id"), int):
                self._command(conn, frame)
        return None

    def _command(self, conn: Any, frame: Mapping[str, Any]) -> None:
        cid = frame["id"]
        if self._handled(cid):
            try:
                self._on_command(frame)
            except Exception:  # one bad command must not drop the connection
                log.exception("command %s failed", cid)
        conn.send(json.dumps({"type": "ack", "id": cid}))

    # -- reconnect loop -----------------------------------------------------------------
    def run(self, stop: threading.Event) -> None:
        while not stop.is_set() and self.stopped is None:
            try:
                code = self.run_once(stop)
            except (DeviceRevokedError, ReenrollRequiredError) as exc:
                self.stopped = exc.code
                return
            except (
                OSError,
                InvalidHandshake,
                InvalidURI,
                ValueError,
                TimeoutError,
                httpx.HTTPError,
                ApiError,
            ) as exc:
                # Network down, TLS/pin failure, HTTP error on upgrade, malformed frame.
                log.info("ws error: %s", type(exc).__name__)
                code = None
            if stop.is_set():
                return
            if code == CLOSE_AUTH:
                try:
                    self.api.refresh()  # expired token → fresh one
                except (DeviceRevokedError, ReenrollRequiredError) as exc:
                    self.stopped = exc.code
                    return
                except (httpx.HTTPError, ApiError):
                    pass
                if self._authed:
                    continue  # token ran out during a good session: reconnect right away
            stop.wait(self.backoff.next_delay())
