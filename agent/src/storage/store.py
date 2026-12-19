"""Local SQLite store of the agent (ARCHITECTURE §3, docs/PRIVACY.md §4).

Tables:
* `policy_cache`  — signed policy documents that already passed signature checks (last 2 kept),
  so rules still apply offline (P-4). Versions only move forward (F4-3).
* `event_queue`   — events waiting for upload, exactly the F3-1 fields the agent sends
  (`ts, type, subject, duration_sec, policy_id`) + the technical `idempotency_key` (P-4).
  Rows are deleted once the server answers accepted/duplicate/expired.
* `counters`      — seconds used per day and bucket (`daily`, app group id); `day_key` comes from
  the server-corrected clock (M6), never the raw system clock.
* `time_anchor`   — one row: trusted time (last server time, or derived from it by
  `engine.timekeeper` checkpoints) + monotonic/wall readings taken with it (M6).
* `agent_state`   — one row (schema v2): last successful server contact (offline expiry, P-5),
  local-unlock wrong-attempt counter / lockout and the end of an active local unlock (D-002).
  v3: extra minutes granted today (`add_minutes`, D-016), an active parent `lock_now` (F4-2)
  — kept so a restart of the service does not undo them — and the wrong-password counter /
  lockout of the legal uninstall (F4-5, D-015).

All methods are thread-safe (one connection + lock): the service tick, sync loop and IPC server
share one store.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 3
POLICY_KEEP = 2  # current + previous last-good version
MAX_QUEUE = 50_000  # offline safety cap; oldest events are dropped first
UPLOAD_BATCH = 500  # server limit per POST /api/v1/events

EVENT_TYPES = frozenset(
    {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
)
EVENT_FIELDS = frozenset({"idempotency_key", "ts", "type", "subject", "duration_sec", "policy_id"})
# Same rule as the server: subject is an app file name, a registrable domain or a short code —
# never a URL, path or query (NT2, F3-1).
_FORBIDDEN_SUBJECT = re.compile(r"[/\\?#@:%&=\t\r\n]")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DAY_KEY = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_SCHEMA_V1 = """
CREATE TABLE policy_cache (
    version      INTEGER PRIMARY KEY,
    body_json    TEXT    NOT NULL,
    signature    TEXT    NOT NULL,
    received_at  REAL    NOT NULL
);
CREATE TABLE event_queue (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key  TEXT    NOT NULL UNIQUE,
    payload_json     TEXT    NOT NULL
);
CREATE TABLE counters (
    day_key   TEXT NOT NULL,
    bucket    TEXT NOT NULL,
    used_sec  REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (day_key, bucket)
);
CREATE TABLE time_anchor (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    server_time  REAL NOT NULL,
    mono_at      REAL NOT NULL,
    wall_at      REAL NOT NULL
);
"""

_SCHEMA_V2 = """
CREATE TABLE agent_state (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    last_contact         REAL,
    unlock_failures      INTEGER NOT NULL DEFAULT 0,
    unlock_locked_until  REAL,
    local_unlock_until   REAL
);
INSERT INTO agent_state (id) VALUES (1);
"""

_SCHEMA_V3 = """
ALTER TABLE agent_state ADD COLUMN bonus_day TEXT;
ALTER TABLE agent_state ADD COLUMN bonus_sec REAL NOT NULL DEFAULT 0;
ALTER TABLE agent_state ADD COLUMN parent_lock_by TEXT;
ALTER TABLE agent_state ADD COLUMN parent_lock_reason TEXT;
ALTER TABLE agent_state ADD COLUMN uninstall_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agent_state ADD COLUMN uninstall_locked_until REAL;
"""


class StoreError(ValueError):
    """Invalid data handed to the store (programming error or tampered input)."""


class StalePolicyError(StoreError):
    """Policy version is not newer than the cached one (F4-3: versions never go back)."""


@dataclass(frozen=True)
class CachedPolicy:
    version: int
    body_json: str  # signed canonical document (D-018), without `sig`
    signature: str
    received_at: float

    def document(self) -> dict[str, Any]:
        return json.loads(self.body_json)


@dataclass(frozen=True)
class AgentState:
    last_contact: float | None  # trusted time of the last successful heartbeat
    unlock_failures: int  # wrong local-unlock secrets in a row (D-002: 5 → 15 min lockout)
    unlock_locked_until: float | None
    local_unlock_until: float | None  # rules lifted at the computer by a parent until then
    bonus_day: str | None = None  # day the extra minutes below belong to (YYYY-MM-DD)
    bonus_sec: float = 0.0  # extra time granted by the parent that day (add_minutes)
    parent_lock_by: str | None = None  # active lock_now: who locked (NT4); None = no lock
    parent_lock_reason: str | None = None
    uninstall_failures: int = 0  # wrong parent passwords for uninstall in a row (D-015)
    uninstall_locked_until: float | None = None


_STATE_FIELDS = (
    "last_contact",
    "unlock_failures",
    "unlock_locked_until",
    "local_unlock_until",
    "bonus_day",
    "bonus_sec",
    "parent_lock_by",
    "parent_lock_reason",
    "uninstall_failures",
    "uninstall_locked_until",
)


@dataclass(frozen=True)
class TimeAnchor:
    server_time: float  # epoch seconds reported by the server
    mono_at: float  # time.monotonic() when that answer arrived
    wall_at: float  # system clock at the same moment (to bridge a reboot, M6)


def validate_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Check an event has exactly the F3-1 fields with sane values; returns a clean copy."""
    keys = set(event)
    if keys != EVENT_FIELDS:
        extra, missing = sorted(keys - EVENT_FIELDS), sorted(EVENT_FIELDS - keys)
        raise StoreError(f"event fields mismatch: extra={extra} missing={missing}")
    key, ts, typ, subject = (
        event["idempotency_key"],
        event["ts"],
        event["type"],
        event["subject"],
    )
    duration, policy_id = event["duration_sec"], event["policy_id"]
    if not isinstance(key, str) or not _UUID.match(key):
        raise StoreError("idempotency_key must be a lowercase UUID")
    if isinstance(ts, bool) or not isinstance(ts, int | float) or ts <= 0:
        raise StoreError("ts must be a positive epoch timestamp")
    if typ not in EVENT_TYPES:
        raise StoreError(f"unknown event type {typ!r}")
    if not isinstance(subject, str) or not 0 < len(subject) <= 253:
        raise StoreError("subject must be a non-empty string")
    if _FORBIDDEN_SUBJECT.search(subject):
        raise StoreError("subject must be an app name or domain, not a URL/path")
    if isinstance(duration, bool) or not isinstance(duration, int) or duration < 0:
        raise StoreError("duration_sec must be a non-negative integer")
    if policy_id is not None and (isinstance(policy_id, bool) or not isinstance(policy_id, int)):
        raise StoreError("policy_id must be an integer or null")
    return {
        "idempotency_key": key,
        "ts": float(ts),
        "type": typ,
        "subject": subject,
        "duration_sec": duration,
        "policy_id": policy_id,
    }


def new_event(
    ts: float, type: str, subject: str, duration_sec: int = 0, policy_id: int | None = None
) -> dict[str, Any]:
    """Build an F3-1 event with a fresh random idempotency key (P-4)."""
    return validate_event(
        {
            "idempotency_key": str(uuid.uuid4()),
            "ts": ts,
            "type": type,
            "subject": subject,
            "duration_sec": duration_sec,
            "policy_id": policy_id,
        }
    )


def _check_day_key(day_key: str) -> None:
    if not _DAY_KEY.match(day_key):
        raise StoreError("day_key must be YYYY-MM-DD")


class AgentStore:
    def __init__(self, db_path: Path | str, max_queue: int = MAX_QUEUE) -> None:
        self.db_path = Path(db_path)
        self.max_queue = max_queue
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path), isolation_level=None, check_same_thread=False, timeout=10
        )
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._migrate()

    # -- lifecycle -----------------------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AgentStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _migrate(self) -> None:
        with self._lock:
            version = self._conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise StoreError(f"agent.db schema v{version} is newer than this agent")
            if version < 1:
                self._conn.executescript(f"BEGIN; {_SCHEMA_V1} PRAGMA user_version = 1; COMMIT;")
            if version < 2:
                self._conn.executescript(f"BEGIN; {_SCHEMA_V2} PRAGMA user_version = 2; COMMIT;")
            if version < 3:
                self._conn.executescript(f"BEGIN; {_SCHEMA_V3} PRAGMA user_version = 3; COMMIT;")

    def _tx(self) -> _Tx:
        return _Tx(self._conn, self._lock)

    # -- policy cache (F4-3, P-4) --------------------------------------------------------
    def save_policy(
        self, version: int, body_json: str, signature: str, received_at: float
    ) -> CachedPolicy:
        """Store a policy whose signature the caller has **already verified**."""
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise StoreError("policy version must be a positive integer")
        with self._tx() as cur:
            latest = cur.execute("SELECT MAX(version) FROM policy_cache").fetchone()[0]
            if latest is not None and version <= latest:
                raise StalePolicyError(f"policy v{version} is not newer than cached v{latest}")
            cur.execute(
                "INSERT INTO policy_cache (version, body_json, signature, received_at) "
                "VALUES (?, ?, ?, ?)",
                (version, body_json, signature, received_at),
            )
            cur.execute(
                "DELETE FROM policy_cache WHERE version NOT IN "
                "(SELECT version FROM policy_cache ORDER BY version DESC LIMIT ?)",
                (POLICY_KEEP,),
            )
        return CachedPolicy(version, body_json, signature, received_at)

    def latest_policy(self) -> CachedPolicy | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT version, body_json, signature, received_at FROM policy_cache "
                "ORDER BY version DESC LIMIT 1"
            ).fetchone()
        return CachedPolicy(*row) if row else None

    def cached_policies(self) -> list[CachedPolicy]:
        """Newest first — lets the caller fall back to the previous last-good version."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT version, body_json, signature, received_at FROM policy_cache "
                "ORDER BY version DESC"
            ).fetchall()
        return [CachedPolicy(*r) for r in rows]

    def drop_policies(self, versions: Iterable[int]) -> int:
        """Remove cache rows that failed verification (else a forged high version would block
        every genuine update as "stale")."""
        versions = list(versions)
        with self._tx() as cur:
            return sum(
                cur.execute("DELETE FROM policy_cache WHERE version = ?", (v,)).rowcount
                for v in versions
            )

    # -- event queue (P-4) ---------------------------------------------------------------
    def enqueue_event(self, event: Mapping[str, Any]) -> str:
        clean = validate_event(event)
        payload = json.dumps(clean, sort_keys=True, separators=(",", ":"))
        with self._tx() as cur:
            cur.execute(
                "INSERT OR IGNORE INTO event_queue (idempotency_key, payload_json) VALUES (?, ?)",
                (clean["idempotency_key"], payload),
            )
            overflow = cur.execute("SELECT COUNT(*) FROM event_queue").fetchone()[0] - (
                self.max_queue
            )
            if overflow > 0:
                cur.execute(
                    "DELETE FROM event_queue WHERE seq IN "
                    "(SELECT seq FROM event_queue ORDER BY seq LIMIT ?)",
                    (overflow,),
                )
        return clean["idempotency_key"]

    def pending_events(self, limit: int = UPLOAD_BATCH) -> list[dict[str, Any]]:
        """Oldest-first batch for `POST /api/v1/events` (≤ 500)."""
        limit = max(1, min(limit, UPLOAD_BATCH))
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM event_queue ORDER BY seq LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def remove_events(self, keys: Iterable[str]) -> int:
        """Drop events the server has acknowledged (accepted, duplicate or expired)."""
        keys = list(keys)
        removed = 0
        with self._tx() as cur:
            for i in range(0, len(keys), 500):
                chunk = keys[i : i + 500]
                marks = ",".join("?" * len(chunk))
                removed += cur.execute(
                    f"DELETE FROM event_queue WHERE idempotency_key IN ({marks})",  # noqa: S608
                    chunk,
                ).rowcount
        return removed

    def pending_count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()[0]

    # -- usage counters (F1-1, M6) -------------------------------------------------------
    def add_usage(self, day_key: str, bucket: str, seconds: float) -> float:
        _check_day_key(day_key)
        if not bucket or seconds < 0:
            raise StoreError("bucket must be set and seconds non-negative")
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO counters (day_key, bucket, used_sec) VALUES (?, ?, ?) "
                "ON CONFLICT (day_key, bucket) "
                "DO UPDATE SET used_sec = used_sec + excluded.used_sec",
                (day_key, bucket, seconds),
            )
            return cur.execute(
                "SELECT used_sec FROM counters WHERE day_key = ? AND bucket = ?",
                (day_key, bucket),
            ).fetchone()[0]

    def usage(self, day_key: str) -> dict[str, float]:
        _check_day_key(day_key)
        with self._lock:
            rows = self._conn.execute(
                "SELECT bucket, used_sec FROM counters WHERE day_key = ?", (day_key,)
            ).fetchall()
        return dict(rows)

    def usage_history(self, days: int = 30) -> dict[str, dict[str, float]]:
        """Return up to ``days`` most recent day_keys (chronological) → ``{bucket: used_sec}``."""
        days = max(1, min(int(days), 90))
        with self._lock:
            day_rows = self._conn.execute(
                "SELECT DISTINCT day_key FROM counters ORDER BY day_key DESC LIMIT ?",
                (days,),
            ).fetchall()
            if not day_rows:
                return {}
            keys = sorted(r[0] for r in day_rows)
            marks = ",".join("?" * len(keys))
            rows = self._conn.execute(
                f"SELECT day_key, bucket, used_sec FROM counters WHERE day_key IN ({marks})",  # noqa: S608
                keys,
            ).fetchall()
        history: dict[str, dict[str, float]] = {k: {} for k in keys}
        for day_key, bucket, used_sec in rows:
            history[day_key][bucket] = float(used_sec)
        return history

    def prune_counters(self, keep_from_day_key: str) -> int:
        """Delete counters of days before `keep_from_day_key` (only today's is needed)."""
        _check_day_key(keep_from_day_key)
        with self._tx() as cur:
            return cur.execute(
                "DELETE FROM counters WHERE day_key < ?", (keep_from_day_key,)
            ).rowcount

    # -- time anchor (M6) ----------------------------------------------------------------
    def save_time_anchor(self, anchor: TimeAnchor) -> None:
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO time_anchor (id, server_time, mono_at, wall_at) VALUES (1, ?, ?, ?) "
                "ON CONFLICT (id) DO UPDATE SET server_time = excluded.server_time, "
                "mono_at = excluded.mono_at, wall_at = excluded.wall_at",
                (anchor.server_time, anchor.mono_at, anchor.wall_at),
            )

    def time_anchor(self) -> TimeAnchor | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT server_time, mono_at, wall_at FROM time_anchor WHERE id = 1"
            ).fetchone()
        return TimeAnchor(*row) if row else None

    # -- agent state (P-5, D-002) -------------------------------------------------------
    def agent_state(self) -> AgentState:
        with self._lock:
            row = self._conn.execute(
                f"SELECT {', '.join(_STATE_FIELDS)} FROM agent_state WHERE id = 1"  # noqa: S608
            ).fetchone()
        return AgentState(*row)

    def update_agent_state(self, **values: float | int | str | None) -> AgentState:
        unknown = set(values) - set(_STATE_FIELDS)
        if unknown:
            raise StoreError(f"unknown agent_state fields {sorted(unknown)}")
        if values:
            cols = ", ".join(f"{k} = ?" for k in values)
            with self._tx() as cur:
                cur.execute(
                    f"UPDATE agent_state SET {cols} WHERE id = 1",  # noqa: S608 — fixed names
                    tuple(values.values()),
                )
        return self.agent_state()

    # -- purge (F3-4, D-021) -------------------------------------------------------------
    def purge_activity(self, keep_day_key: str) -> dict[str, int]:
        """`purge_data` command: erase the child's activity data held on this machine.

        Deletes the whole event queue and every usage counter except today's (today's total is
        still needed to enforce the daily limit; resetting it would hand out a fresh quota).
        Signed policies and the time anchor are rules/technical data, kept like on the server
        (D-021).
        """
        _check_day_key(keep_day_key)
        with self._tx() as cur:
            events = cur.execute("DELETE FROM event_queue").rowcount
            counters = cur.execute(
                "DELETE FROM counters WHERE day_key <> ?", (keep_day_key,)
            ).rowcount
        return {"events": events, "counters": counters}


class _Tx:
    """`with store._tx() as cur:` — lock + BEGIN IMMEDIATE / COMMIT or ROLLBACK."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn, self._lock = conn, lock

    def __enter__(self) -> sqlite3.Cursor:
        self._lock.acquire()
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except BaseException:
            self._lock.release()
            raise
        return self._conn.cursor()

    def __exit__(self, exc_type: object, *exc: object) -> None:
        try:
            self._conn.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self._lock.release()
