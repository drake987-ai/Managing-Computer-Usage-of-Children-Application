"""Background sync: heartbeat every 60 s, policy fetch, batched event upload, backoff (P-2, P-4).

One `sync_once()`:
1. `POST /api/v1/heartbeat` with policy version, state, today's counters, clock-tamper report
   and the ids of commands already handled (acks). The reply re-anchors the timekeeper (M6).
2. If the server has a newer policy → `GET /api/v1/policy` → `PolicyKeeper.offer()` (signature
   checked; a tampered or older document is refused and the last-good one stays, F4-3).
3. Commands in the reply (fallback path when the WebSocket is down) go to `on_command`, once per
   id; their ids are acked in the next heartbeat (PROTOCOL P-2/P-3: commands are idempotent).
4. Queued events go up in batches of ≤ 500 and leave the queue only once the server answered
   (accepted, duplicate or expired) — a lost reply just means a resend that the server dedupes by
   `idempotency_key`, so an outage never creates duplicates (P-4).

`run()` repeats this every `interval_sec`; on network/server errors it waits with exponential
backoff (5 s → 10 s → … ≤ 5 min, with jitter). A revoked device or dead refresh token stops the
loop: the tray tells the child a parent must reconnect the computer.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from engine.policy_model import PolicyRejected
from engine.quota import DAILY_BUCKET
from engine.timekeeper import Timekeeper
from storage import AgentStore
from sync.client import AgentClient, ApiError, DeviceRevokedError, ReenrollRequiredError
from sync.policy import PolicyKeeper

log = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SEC = 60.0
MAX_BATCHES_PER_SYNC = 20  # ≤ 10 000 events per round, the rest next time
MAX_ACKS = 100  # server limit per heartbeat
_GROUP_KEY_OK = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")
STATES = frozenset({"active", "idle", "locked", "offline_grace", "no_tray"})


class Backoff:
    """5 s, 10 s, 20 s … capped at 5 min, ± 20 % jitter; `reset()` after a success."""

    def __init__(
        self,
        base: float = 5.0,
        cap: float = 300.0,
        jitter: float = 0.2,
        rand: Callable[[], float] = random.random,
    ) -> None:
        self.base, self.cap, self.jitter, self._rand = base, cap, jitter, rand
        self.failures = 0

    def next_delay(self) -> float:
        delay = min(self.cap, self.base * 2**self.failures)
        self.failures += 1
        return delay * (1 + self.jitter * (2 * self._rand() - 1))

    def reset(self) -> None:
        self.failures = 0


@dataclass
class SyncResult:
    ok: bool
    server_time: float | None = None
    policy_version: int = 0
    policy_rejected: str | None = None  # PolicyRejected.reason
    events_sent: int = 0
    events_dropped: int = 0
    commands: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class SyncStopped(RuntimeError):  # noqa: N818 — "sync stopped: device revoked"
    """Sync can no longer run without a parent (device revoked / re-enrollment needed)."""


class SyncLoop:
    def __init__(
        self,
        api: AgentClient,
        store: AgentStore,
        keeper: PolicyKeeper,
        timekeeper: Timekeeper,
        *,
        state: Callable[[], str] = lambda: "active",
        on_contact: Callable[[float], None] | None = None,
        on_command: Callable[[Mapping[str, Any]], None] | None = None,
        interval_sec: float = HEARTBEAT_INTERVAL_SEC,
        backoff: Backoff | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.api, self.store, self.keeper, self.timekeeper = api, store, keeper, timekeeper
        self._state = state
        self._on_command = on_command
        self._on_contact = on_contact  # e.g. LocalUnlock.on_server_contact (P-5)
        self.interval_sec = interval_sec
        self.backoff = backoff or Backoff()
        self._mono, self._wall = monotonic, wall
        self._lock = threading.Lock()
        self._acks: list[int] = []  # handled, not yet acknowledged to the server
        self._seen: deque[int] = deque(maxlen=500)  # command ids already handled
        self.stopped: SyncStopped | None = None
        self.last_success: float | None = None  # trusted time of the last good heartbeat

    # -- commands ----------------------------------------------------------------------
    def command_handled(self, command_id: int) -> bool:
        """Mark a command id as handled (also used by the WS client); False if seen before."""
        with self._lock:
            if command_id in self._seen:
                return False
            self._seen.append(command_id)
            self._acks.append(command_id)
            return True

    def _dispatch(self, commands: list[dict[str, Any]]) -> list[dict[str, Any]]:
        fresh = []
        for cmd in commands:
            cid = cmd.get("id")
            if isinstance(cid, int) and not isinstance(cid, bool) and self.command_handled(cid):
                fresh.append(cmd)
                if self._on_command is not None:
                    try:
                        self._on_command(cmd)
                    except Exception:  # a bad command must not stop syncing
                        log.exception("command %s failed", cid)
            elif isinstance(cid, int):
                with self._lock:  # re-sent because our ack was lost: ack again
                    if cid not in self._acks:
                        self._acks.append(cid)
        return fresh

    # -- heartbeat ---------------------------------------------------------------------
    def _tz(self) -> str | None:
        policy = self.keeper.current
        tz = policy.body.get("timezone") if policy else None
        return tz if isinstance(tz, str) else None

    def heartbeat_body(self) -> tuple[dict[str, Any], int, list[int]]:
        usage = self.store.usage(self.timekeeper.day_key(self._tz()))
        groups = {
            k: min(86_400, int(v))
            for k, v in sorted(usage.items())
            if k != DAILY_BUCKET and k and k[0].isalpha() and set(k) <= _GROUP_KEY_OK
        }
        tamper, tamper_count = self.timekeeper.tamper_report()
        state = self._state()
        with self._lock:
            acks = self._acks[:MAX_ACKS]
        body = {
            "policy_version": self.keeper.version,
            "state": state if state in STATES else "active",
            "quota_used_sec": {
                "daily": min(86_400, int(usage.get(DAILY_BUCKET, 0))),
                "groups": dict(list(groups.items())[:20]),
            },
            "client_wall_time": self._wall(),
            "mono_elapsed": max(0.0, self._mono()),
            "clock_tamper": tamper,
            "acked_command_ids": acks,
        }
        return body, tamper_count, acks

    def sync_once(self) -> SyncResult:
        if self.stopped is not None:
            return SyncResult(ok=False, error=str(self.stopped))
        try:
            return self._sync()
        except (DeviceRevokedError, ReenrollRequiredError) as exc:
            self.stopped = SyncStopped(exc.code)
            log.warning("sync stopped: %s", exc.code)
            return SyncResult(ok=False, error=exc.code, policy_version=self.keeper.version)
        except (httpx.HTTPError, ApiError, ValueError, KeyError, TypeError) as exc:
            # Network down, server error or a malformed reply: retry later with backoff.
            return SyncResult(
                ok=False, error=type(exc).__name__, policy_version=self.keeper.version
            )

    def _sync(self) -> SyncResult:
        body, tamper_count, acks = self.heartbeat_body()
        sent_at = self._mono()
        reply = self.api.request("POST", "/api/v1/heartbeat", json=body)
        received_at = self._mono()
        # Server time ≈ the middle of the round trip (same idea as NTP).
        server_time = float(reply["server_time"])
        self.timekeeper.on_server_time(server_time, (sent_at + received_at) / 2)
        self.timekeeper.clear_tamper(tamper_count)
        with self._lock:
            self._acks = [a for a in self._acks if a not in acks]
        self.last_success = self.timekeeper.now()
        if self._on_contact is not None:
            self._on_contact(self.last_success)
        result = SyncResult(ok=True, server_time=server_time)

        latest = int(reply.get("latest_policy_version") or 0)
        if latest > self.keeper.version:
            result.policy_rejected = self.fetch_policy()
        result.policy_version = self.keeper.version
        result.commands = self._dispatch(list(reply.get("commands") or []))
        result.events_sent, result.events_dropped = self.upload_events()
        return result

    def fetch_policy(self) -> str | None:
        """Download and apply the current policy; returns the rejection reason, if any."""
        try:
            doc = self.api.request("GET", "/api/v1/policy")
        except ApiError as exc:
            if exc.status == 404:  # no_policy yet
                return None
            raise
        try:
            self.keeper.offer(doc)
        except PolicyRejected as exc:
            log.warning("policy refused: %s", exc)
            return exc.reason
        return None

    # -- events ------------------------------------------------------------------------
    def upload_events(self) -> tuple[int, int]:
        """Send queued events oldest-first; returns (sent, dropped as invalid)."""
        sent = dropped = 0
        for _ in range(MAX_BATCHES_PER_SYNC):
            batch = self.store.pending_events()
            if not batch:
                break
            try:
                self.api.request("POST", "/api/v1/events", json={"events": batch})
            except ApiError as exc:
                if exc.status != 422:
                    raise
                ok, bad = self._upload_one_by_one(batch)
                sent, dropped = sent + ok, dropped + bad
                continue
            self.store.remove_events(e["idempotency_key"] for e in batch)
            sent += len(batch)
        return sent, dropped

    def _upload_one_by_one(self, batch: list[dict[str, Any]]) -> tuple[int, int]:
        """A batch the server refused (422): find the bad event so the queue is not stuck."""
        ok = bad = 0
        for event in batch:
            try:
                self.api.request("POST", "/api/v1/events", json={"events": [event]})
                ok += 1
            except ApiError as exc:
                if exc.status != 422:
                    raise
                log.warning("server refused event type=%s; dropped", event.get("type"))
                bad += 1
            self.store.remove_events([event["idempotency_key"]])
        return ok, bad

    # -- loop --------------------------------------------------------------------------
    def run(self, stop: threading.Event) -> None:
        """Sync until `stop` is set or the device is revoked."""
        while not stop.is_set():
            result = self.sync_once()
            if self.stopped is not None:
                return
            if result.ok:
                self.backoff.reset()
                delay = self.interval_sec
            else:
                delay = self.backoff.next_delay()
                log.info("sync failed (%s), retry in %.0f s", result.error, delay)
            stop.wait(delay)
