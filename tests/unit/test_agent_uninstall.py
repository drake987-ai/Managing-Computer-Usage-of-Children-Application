"""F4-5/D-015: service kiểm mật khẩu gỡ cài đặt — server trước, băm cục bộ khi mất mạng,
5 lần sai → khóa 15' (giữ qua khởi động lại)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from argon2 import PasswordHasher

from engine.policy_model import SignedPolicy
from service.uninstall import LOCKOUT_SEC, UninstallGuard, server_verifier
from storage import AgentStore
from sync.client import ApiError

FAST = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # tests only
LOCAL_SECRET = "mo-khoa-tai-may-2026"


def policy(with_hash: bool = True) -> SignedPolicy:
    body: dict[str, Any] = {"local_unlock_hash": FAST.hash(LOCAL_SECRET) if with_hash else None}
    return SignedPolicy(1, 1, 1, "Mẹ", body, json.dumps(body), "sig")


class Clock:
    t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def store(tmp_path: Path) -> Iterator[AgentStore]:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


def down(_password: str) -> str:
    raise httpx.ConnectError("offline")


def test_online_server_decides(store: AgentStore) -> None:
    """F4-5: có mạng → server kiểm mật khẩu PH (không dùng băm cục bộ)."""
    seen: list[str] = []

    def server(pw: str) -> str:
        seen.append(pw)
        return "ok" if pw == "dung-mat-khau" else "wrong_password"

    guard = UninstallGuard(store, policy, server, hasher=FAST)
    assert guard.verify(LOCAL_SECRET).code == "wrong_password"
    check = guard.verify("dung-mat-khau")
    assert check.ok and check.via == "server"
    assert store.agent_state().uninstall_failures == 0


def test_offline_falls_back_to_local_unlock_hash(store: AgentStore) -> None:
    """F4-5, D-015/D-025: mất mạng → so với băm mật khẩu mở khóa tại máy trong luật đã ký."""
    guard = UninstallGuard(store, policy, down, hasher=FAST)
    check = guard.verify(LOCAL_SECRET)
    assert check.ok and check.via == "local"
    no_hash = UninstallGuard(store, lambda: policy(False), down, hasher=FAST)
    assert no_hash.verify(LOCAL_SECRET).code == "not_configured"


def test_five_wrong_lock_15_minutes_even_after_restart(store: AgentStore) -> None:
    """F4-5: 5 lần sai liên tiếp → khóa 15'; tạo lại guard (khởi động lại) vẫn khóa;
    hết hạn → thử lại."""
    clock = Clock()
    guard = UninstallGuard(store, policy, down, hasher=FAST, clock=clock)
    for left in (4, 3, 2, 1):
        assert guard.verify("sai").message.endswith(f"Còn {left} lần thử.")
    assert guard.verify("sai").code == "locked"
    restarted = UninstallGuard(store, policy, down, hasher=FAST, clock=clock)
    assert restarted.verify(LOCAL_SECRET).code == "locked"
    clock.t += LOCKOUT_SEC + 1
    assert restarted.verify(LOCAL_SECRET).ok


def test_server_lockout_is_mirrored_locally(store: AgentStore) -> None:
    """F5-1: server báo đang khóa (423) → agent cũng khóa, không cho thử băm cục bộ."""
    guard = UninstallGuard(store, policy, lambda pw: "locked", hasher=FAST)
    assert guard.verify(LOCAL_SECRET).code == "locked"
    assert store.agent_state().uninstall_locked_until is not None


def test_server_verifier_maps_api_errors() -> None:
    """P-3: 403 → sai, 423 → khóa, 5xx → coi như mất mạng (ném lỗi cho guard xử lý)."""

    class Api:
        def __init__(self, status: int | None) -> None:
            self.status = status

        def request(self, method: str, path: str, json: Any = None) -> Any:
            assert (method, path) == ("POST", "/api/v1/uninstall") and "password" in json
            if self.status is not None:
                raise ApiError(self.status, "x")
            return {"ok": True}

    assert server_verifier(Api(None))("p") == "ok"
    assert server_verifier(Api(403))("p") == "wrong_password"
    assert server_verifier(Api(423))("p") == "locked"
    with pytest.raises(ApiError):
        server_verifier(Api(503))("p")


def test_server_5xx_uses_local_check(store: AgentStore) -> None:
    """M5: server lỗi 5xx → dùng băm cục bộ."""

    def broken(_pw: str) -> str:
        raise ApiError(503, "unavailable")

    assert UninstallGuard(store, policy, broken, hasher=FAST).verify(LOCAL_SECRET).via == "local"


def test_empty_or_huge_password_counts_as_wrong(store: AgentStore) -> None:
    """F4-5: mật khẩu rỗng/quá dài không gửi đi, tính là sai."""
    calls: list[str] = []
    guard = UninstallGuard(store, policy, lambda pw: calls.append(pw) or "ok", hasher=FAST)
    assert guard.verify("").code == "wrong_password"
    assert guard.verify("x" * 300).code == "wrong_password"
    assert calls == []
