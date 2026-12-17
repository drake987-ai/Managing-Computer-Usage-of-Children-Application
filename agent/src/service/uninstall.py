"""Legal uninstall (F4-5, D-015): the parent's password, checked by the **service**, never the tray.

* Online: ``POST /api/v1/uninstall {password}`` — the server checks the dashboard password of the
  parent who owns this device, locks for 15 min after 5 wrong tries and writes the audit log the
  parent and the child can read.
* Server unreachable: the parent's local unlock password (D-002/D-025, argon2id hash inside the
  signed policy) is accepted instead — the same secret that lifts the rules offline.
* Locally too, 5 wrong passwords in a row → 15 min lockout, stored in ``agent_state`` with
  trusted time (a restart or clock change does not reset it).

The password is never stored or logged. On success the caller restores DNS, removes the
firewall rule and the service (``agent/scripts/uninstall_service.ps1``).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from engine.policy_model import SignedPolicy
from storage import AgentStore
from sync.client import ApiError

MAX_FAILURES = 5
LOCKOUT_SEC = 15 * 60
MAX_PASSWORD_LEN = 256


@dataclass(frozen=True)
class UninstallCheck:
    ok: bool
    code: str  # ok | wrong_password | locked | not_configured
    message: str  # Vietnamese, for the parent at the child's computer
    via: str | None = None  # server | local


ServerVerify = Callable[[str], str]  # password → "ok" | "wrong_password" | "locked"; raises if down


def server_verifier(api: object) -> ServerVerify:
    """Wrap `sync.client.AgentClient` for `UninstallGuard`."""

    def verify(password: str) -> str:
        try:
            api.request("POST", "/api/v1/uninstall", json={"password": password})  # type: ignore[attr-defined]
        except ApiError as exc:
            if exc.status == 403:
                return "wrong_password"
            if exc.status == 423:
                return "locked"
            raise
        return "ok"

    return verify


class UninstallGuard:
    def __init__(
        self,
        store: AgentStore,
        current_policy: Callable[[], SignedPolicy | None],
        server: ServerVerify | None = None,
        *,
        hasher: PasswordHasher | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store = store
        self._policy = current_policy
        self._server = server
        self._hasher = hasher or PasswordHasher()
        self._clock = clock

    def _locked(self, until: float, now: float) -> UninstallCheck:
        minutes = max(1, round((until - now) / 60))
        return UninstallCheck(False, "locked", f"Nhập sai nhiều lần. Thử lại sau {minutes} phút.")

    def _ask_server(self, password: str) -> str | None:
        if self._server is None:
            return None
        try:
            return self._server(password)
        except (httpx.HTTPError, OSError):
            return None  # unreachable → local check
        except ApiError as exc:
            if exc.status >= 500:
                return None
            raise

    def _local(self, password: str) -> str | None:
        policy = self._policy()
        secret_hash = policy.body.get("local_unlock_hash") if policy else None
        if not isinstance(secret_hash, str) or not secret_hash:
            return None
        try:
            ok = self._hasher.verify(secret_hash, password)
        except (VerificationError, InvalidHashError):
            ok = False
        return "ok" if ok else "wrong_password"

    def verify(self, password: str) -> UninstallCheck:
        now = self._clock()
        state = self.store.agent_state()
        until = state.uninstall_locked_until
        if until is not None and until > now:
            return self._locked(until, now)
        if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LEN:
            outcome, via = "wrong_password", None
        else:
            outcome, via = self._ask_server(password), "server"
            if outcome is None:
                outcome, via = self._local(password), "local"
        if outcome is None:
            return UninstallCheck(
                False,
                "not_configured",
                "Không kết nối được máy chủ và chưa có mật khẩu mở khóa tại máy. "
                "Hãy kết nối mạng rồi thử lại.",
            )
        if outcome == "ok":
            self.store.update_agent_state(uninstall_failures=0, uninstall_locked_until=None)
            return UninstallCheck(True, "ok", "Mật khẩu đúng. Đang gỡ ứng dụng.", via)
        if outcome == "locked":  # the server's own lockout
            self.store.update_agent_state(uninstall_locked_until=now + LOCKOUT_SEC)
            return self._locked(now + LOCKOUT_SEC, now)
        failures = state.uninstall_failures + 1
        if failures >= MAX_FAILURES:
            self.store.update_agent_state(
                uninstall_failures=0, uninstall_locked_until=now + LOCKOUT_SEC
            )
            return self._locked(now + LOCKOUT_SEC, now)
        self.store.update_agent_state(uninstall_failures=failures)
        left = MAX_FAILURES - failures
        return UninstallCheck(False, "wrong_password", f"Mật khẩu chưa đúng. Còn {left} lần thử.")
