"""Keep the last good signed policy (F4-3, P-4).

* `offer(doc)` — a policy just fetched from the server: verified (signature, child, shape),
  refused if its version is not newer than the current one, then cached and applied.
* On start, cached rows are verified **again** (the data folder is ACL-protected, but a copy
  edited offline must not become rules): the newest row that verifies is the last-good policy;
  a row that fails is ignored and the previous version is used.
* A refused policy never replaces the current one. `last_rejection` keeps the reason so the
  sync loop can log it; the server sees it anyway because heartbeats keep reporting the old
  `policy_version`.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from engine.policy_model import (
    PolicyRejected,
    SignedPolicy,
    signed_from_cache,
    verify_signed_policy,
)
from storage import AgentStore, StalePolicyError


class PolicyKeeper:
    def __init__(
        self,
        store: AgentStore,
        verify_key_b64: str | None,
        child_id: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._key = verify_key_b64
        self._child_id = child_id
        self._clock = clock
        self._lock = threading.Lock()
        self.last_rejection: PolicyRejected | None = None
        self._current, self._received_at = self._load_last_good()

    def _load_last_good(self) -> tuple[SignedPolicy | None, float | None]:
        bad: list[int] = []
        found: tuple[SignedPolicy | None, float | None] = (None, None)
        for row in self._store.cached_policies():
            try:
                policy = self._verify_cached(row.body_json, row.signature, row.version)
            except PolicyRejected as exc:
                self.last_rejection = exc
                bad.append(row.version)
                continue
            found = (policy, row.received_at)
            break
        if bad:
            self._store.drop_policies(bad)
        return found

    def _verify_cached(self, body_json: str, sig: str, version: int) -> SignedPolicy:
        try:
            doc = signed_from_cache(body_json, sig)
        except PolicyRejected:
            raise
        except ValueError as exc:  # corrupt JSON in the cache row
            raise PolicyRejected("malformed", "bản cache hỏng") from exc
        policy = verify_signed_policy(doc, self._key, self._child_id)
        if policy.version != version:
            raise PolicyRejected("malformed", "version trong cache không khớp")
        return policy

    @property
    def current(self) -> SignedPolicy | None:
        return self._current

    @property
    def version(self) -> int:
        """What heartbeats report (0 = no policy yet, PROTOCOL P-2)."""
        return self._current.version if self._current else 0

    @property
    def received_at(self) -> float | None:
        """When the current policy was received — the offline-expiry clock (P-5, D-002)."""
        return self._received_at

    def offer(self, signed: Mapping[str, Any]) -> SignedPolicy:
        """Verify + apply a server policy, or raise `PolicyRejected` keeping the current one."""
        with self._lock:
            try:
                policy = verify_signed_policy(signed, self._key, self._child_id)
                if self._current is not None and policy.version <= self._current.version:
                    raise PolicyRejected(
                        "stale_version",
                        f"v{policy.version} không mới hơn v{self._current.version}",
                    )
                received_at = self._clock()
                try:
                    self._store.save_policy(
                        policy.version, policy.document_json, policy.sig, received_at
                    )
                except StalePolicyError as exc:  # cache already holds a newer (unverified?) row
                    raise PolicyRejected("stale_version", str(exc)) from exc
            except PolicyRejected as exc:
                self.last_rejection = exc
                raise
            self._current, self._received_at = policy, received_at
            self.last_rejection = None
            return policy
