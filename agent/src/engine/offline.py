"""Offline operation and policy expiry (P-4, P-5, D-002).

D-002 "fail-safe có giới hạn": without the server the agent keeps enforcing the **last signed
policy** — never looser, never stricter. After `offline.max_days` (7) without a successful
heartbeat the tray tells the child to ask a parent to reconnect the computer (NT4), and a parent
may lift the rules **at the computer** with the local unlock secret:

* only its argon2id hash is known to the agent, delivered inside the signed policy (D-025);
* 5 wrong secrets → 15 minutes locked (same as F5-1), counted on trusted time and stored in
  SQLite, so neither changing the clock nor restarting the computer resets it;
* a success lifts the rules for `LOCAL_UNLOCK_SEC` (2 h, like the parent pause F4-6) and queues
  an `override_granted` event (subject `local_unlock`), uploaded when the server is back;
* the next successful heartbeat ends the local unlock: the parent's rules apply again.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from engine.policy_model import SignedPolicy
from storage import AgentStore, new_event

DEFAULT_MAX_DAYS = 7
DAY_SEC = 86_400
MAX_UNLOCK_FAILURES = 5
UNLOCK_LOCKOUT_SEC = 15 * 60
LOCAL_UNLOCK_SEC = 2 * 3600
MAX_SECRET_LEN = 256
LOCAL_UNLOCK_SUBJECT = "local_unlock"

RECONNECT_MESSAGE = (
    "Máy chưa kết nối được với máy chủ {days} ngày rồi. Con hãy nhờ bố mẹ kết nối lại nhé!"
)


def max_offline_days(body: Mapping[str, Any] | None) -> int:
    offline = (body or {}).get("offline") or {}
    days = offline.get("max_days") if isinstance(offline, Mapping) else None
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        return DEFAULT_MAX_DAYS
    return days


@dataclass(frozen=True)
class OfflineStatus:
    offline_sec: float  # since the last successful heartbeat (0 if unknown)
    max_days: int
    expired: bool  # longer than max_days: show the reconnect message, allow local unlock
    message: str | None  # for the child (NT4), only when expired


def offline_status(
    now: float, last_contact: float | None, body: Mapping[str, Any] | None
) -> OfflineStatus:
    max_days = max_offline_days(body)
    if last_contact is None:
        return OfflineStatus(0.0, max_days, False, None)
    offline = max(0.0, now - last_contact)
    expired = offline > max_days * DAY_SEC
    message = RECONNECT_MESSAGE.format(days=int(offline // DAY_SEC)) if expired else None
    return OfflineStatus(offline, max_days, expired, message)


@dataclass(frozen=True)
class UnlockResult:
    ok: bool
    code: str  # unlocked | wrong_secret | locked | not_needed | not_configured
    message: str  # for the tray, short Vietnamese sentence
    until: float | None = None  # rules lifted until (ok) / retry allowed at (locked)


class LocalUnlock:
    """Checks the parent's local unlock secret in the **service** (never in the tray, D-015)."""

    def __init__(
        self,
        store: AgentStore,
        current_policy: Callable[[], SignedPolicy | None],
        hasher: PasswordHasher | None = None,
    ) -> None:
        self.store = store
        self._policy = current_policy
        self._hasher = hasher or PasswordHasher()

    def status(self, now: float) -> OfflineStatus:
        policy = self._policy()
        return offline_status(now, self.store.agent_state().last_contact, policy and policy.body)

    def active_until(self, now: float) -> float | None:
        until = self.store.agent_state().local_unlock_until
        return until if until is not None and until > now else None

    def on_server_contact(self, now: float) -> None:
        """A heartbeat got through: not offline any more, the parent's rules apply again."""
        self.store.update_agent_state(last_contact=now, local_unlock_until=None)

    def try_unlock(self, secret: str, now: float) -> UnlockResult:
        policy = self._policy()
        secret_hash = policy.body.get("local_unlock_hash") if policy else None
        if not isinstance(secret_hash, str) or not secret_hash:
            return UnlockResult(
                False, "not_configured", "Bố mẹ chưa đặt mật khẩu mở khóa tại máy trên trang web."
            )
        if not self.status(now).expired:
            return UnlockResult(
                False,
                "not_needed",
                "Máy vẫn kết nối với máy chủ. Bố mẹ đổi luật trên trang web nhé.",
            )
        state = self.store.agent_state()
        if state.unlock_locked_until is not None and state.unlock_locked_until > now:
            minutes = max(1, round((state.unlock_locked_until - now) / 60))
            return UnlockResult(
                False,
                "locked",
                f"Nhập sai nhiều lần. Thử lại sau {minutes} phút.",
                state.unlock_locked_until,
            )
        if self._verify(secret_hash, secret):
            until = now + LOCAL_UNLOCK_SEC
            self.store.update_agent_state(
                unlock_failures=0, unlock_locked_until=None, local_unlock_until=until
            )
            self.store.enqueue_event(
                new_event(
                    now,
                    "override_granted",
                    LOCAL_UNLOCK_SUBJECT,
                    LOCAL_UNLOCK_SEC,
                    policy.policy_id,
                )
            )
            return UnlockResult(True, "unlocked", "Bố mẹ đã mở khóa máy trong 2 giờ.", until)
        failures = state.unlock_failures + 1
        if failures >= MAX_UNLOCK_FAILURES:
            locked_until = now + UNLOCK_LOCKOUT_SEC
            self.store.update_agent_state(unlock_failures=0, unlock_locked_until=locked_until)
            return UnlockResult(
                False, "locked", "Nhập sai nhiều lần. Thử lại sau 15 phút.", locked_until
            )
        self.store.update_agent_state(unlock_failures=failures)
        left = MAX_UNLOCK_FAILURES - failures
        return UnlockResult(False, "wrong_secret", f"Mật khẩu chưa đúng. Còn {left} lần thử.")

    def _verify(self, secret_hash: str, secret: str) -> bool:
        if not isinstance(secret, str) or not secret or len(secret) > MAX_SECRET_LEN:
            return False
        try:
            return self._hasher.verify(secret_hash, secret)
        except (VerificationError, InvalidHashError):
            return False
