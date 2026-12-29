"""Offline expiry and local parent unlock on the agent (P-4, P-5, D-002)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from argon2 import PasswordHasher

from engine.decision import LOCAL_UNLOCK, evaluate
from engine.offline import (
    DAY_SEC,
    LOCAL_UNLOCK_SEC,
    LOCAL_UNLOCK_SUBJECT,
    LocalUnlock,
    max_offline_days,
    offline_status,
)
from engine.policy_model import SignedPolicy
from engine.timekeeper import get_zone
from storage import AgentStore

TZ = "Asia/Ho_Chi_Minh"
T0 = datetime(2026, 12, 17, 10, tzinfo=get_zone(TZ)).timestamp()
SECRET = "mo-khoa-tai-may-2026"
FAST = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # tests only


def make_policy(secret_hash: str | None = None, **body_over: Any) -> SignedPolicy:
    body: dict[str, Any] = {
        "timezone": TZ,
        "quota": {"weekday_min": 0, "weekend_min": 0},
        "schedule": ["0" * 48] * 7,  # everything closed
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "offline": {"max_days": 7, "on_expire": "keep_last_signed"},
        "paused_until": None,
        "local_unlock_hash": secret_hash,
    }
    body.update(body_over)
    return SignedPolicy(42, 3, 1, "Mẹ Lan", body, json.dumps(body), "sig")


@pytest.fixture
def store(tmp_path: Path) -> AgentStore:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


@pytest.fixture
def policy() -> SignedPolicy:
    return make_policy(FAST.hash(SECRET))


def offline_for(store: AgentStore, days: float) -> float:
    """Last contact `days` ago; returns 'now'."""
    store.update_agent_state(last_contact=T0)
    return T0 + days * DAY_SEC


def unlocker(store: AgentStore, policy: SignedPolicy | None) -> LocalUnlock:
    return LocalUnlock(store, lambda: policy, FAST)


# -- expiry -----------------------------------------------------------------------------------


def test_not_expired_within_max_days() -> None:
    """P-5/D-002: mất mạng ≤ 7 ngày → vẫn áp luật đã ký, chưa báo gì thêm."""
    status = offline_status(T0 + 7 * DAY_SEC, T0, make_policy().body)
    assert not status.expired and status.message is None and status.max_days == 7


def test_expired_after_max_days_tells_child_to_ask_parent() -> None:
    """P-5/D-002, NT4: quá 7 ngày → thông báo cho trẻ nhờ bố mẹ kết nối lại."""
    status = offline_status(T0 + 8 * DAY_SEC, T0, make_policy().body)
    assert status.expired
    assert status.message is not None and "8 ngày" in status.message and "bố mẹ" in status.message


def test_never_synced_is_not_expired() -> None:
    """P-5: chưa từng có liên lạc (vừa cài) → không coi là hết hạn."""
    assert offline_status(T0, None, None).expired is False


def test_max_days_from_policy_with_safe_default() -> None:
    """P-5: N lấy từ policy (offline.max_days), giá trị hỏng → 7."""
    assert max_offline_days({"offline": {"max_days": 3}}) == 3
    assert max_offline_days({"offline": {"max_days": 0}}) == 7
    assert max_offline_days(None) == 7


def test_rules_stay_the_same_while_offline() -> None:
    """P-5, D-002: hết hạn ngoại tuyến không nới luật — máy vẫn khóa theo policy đã ký."""
    decision, _ = evaluate(make_policy().body, "Mẹ Lan", T0 + 30 * DAY_SEC, {"daily": 0})
    assert decision.lock is True


# -- local unlock -----------------------------------------------------------------------------


def test_correct_secret_after_expiry_lifts_rules_for_2_hours(
    store: AgentStore, policy: SignedPolicy
) -> None:
    """P-5, D-002: PH nhập đúng mật khẩu tại máy sau 7 ngày mất mạng → bỏ luật 2 giờ, ghi sự
    kiện."""
    now = offline_for(store, 8)
    result = unlocker(store, policy).try_unlock(SECRET, now)
    assert result.ok and result.code == "unlocked" and result.until == now + LOCAL_UNLOCK_SEC
    assert unlocker(store, policy).active_until(now + 60) == now + LOCAL_UNLOCK_SEC
    events = store.pending_events()
    assert [(e["type"], e["subject"], e["policy_id"]) for e in events] == [
        ("override_granted", LOCAL_UNLOCK_SUBJECT, 42)
    ]
    assert events[0]["duration_sec"] == LOCAL_UNLOCK_SEC
    decision, _ = evaluate(
        policy.body, "Mẹ Lan", now + 60, {"daily": 0}, local_unlock_until=now + LOCAL_UNLOCK_SEC
    )
    assert decision.lock is False
    assert decision.paused is not None and decision.paused.code == LOCAL_UNLOCK
    after, _ = evaluate(
        policy.body,
        "Mẹ Lan",
        now + LOCAL_UNLOCK_SEC,
        {"daily": 0},
        local_unlock_until=now + LOCAL_UNLOCK_SEC,
    )
    assert after.lock is True


def test_unlock_refused_while_server_reachable(store: AgentStore, policy: SignedPolicy) -> None:
    """P-5, D-002: chưa quá 7 ngày → không mở khóa tại máy (PH dùng trang web)."""
    now = offline_for(store, 2)
    result = unlocker(store, policy).try_unlock(SECRET, now)
    assert not result.ok and result.code == "not_needed"
    assert store.pending_count() == 0


def test_unlock_needs_a_configured_secret(store: AgentStore) -> None:
    """P-5, D-002: PH chưa đặt mật khẩu mở khóa → báo rõ, không có cách mở mặc định."""
    now = offline_for(store, 10)
    assert unlocker(store, make_policy(None)).try_unlock("bat-ky", now).code == "not_configured"
    assert unlocker(store, None).try_unlock("bat-ky", now).code == "not_configured"


def test_five_wrong_secrets_lock_for_15_minutes_even_after_restart(
    store: AgentStore, policy: SignedPolicy
) -> None:
    """D-002/F5-1: 5 lần sai → khóa 15 phút; khởi động lại agent không xóa được."""
    now = offline_for(store, 8)
    lu = unlocker(store, policy)
    messages = [lu.try_unlock("sai-roi", now + i).message for i in range(4)]
    assert messages[-1] == "Mật khẩu chưa đúng. Còn 1 lần thử."
    fifth = lu.try_unlock("sai-roi", now + 5)
    assert fifth.code == "locked" and fifth.until == now + 5 + 15 * 60
    restarted = unlocker(store, policy)  # new process, same agent.db
    still = restarted.try_unlock(SECRET, now + 10 * 60)
    assert still.code == "locked" and "phút" in still.message
    assert restarted.try_unlock(SECRET, now + 16 * 60).ok


def test_oversized_or_empty_secret_is_just_wrong(store: AgentStore, policy: SignedPolicy) -> None:
    """P-5, D-002: chuỗi rỗng / quá dài → sai (không gọi argon2 với dữ liệu lớn)."""
    now = offline_for(store, 8)
    lu = unlocker(store, policy)
    assert lu.try_unlock("", now).code == "wrong_secret"
    assert lu.try_unlock("x" * 10_000, now).code == "wrong_secret"


def test_server_contact_ends_local_unlock(store: AgentStore, policy: SignedPolicy) -> None:
    """P-5, D-002: có kết nối lại → hết mở khóa tại máy, luật của PH áp lại; mốc liên lạc cập
    nhật."""
    now = offline_for(store, 8)
    lu = unlocker(store, policy)
    assert lu.try_unlock(SECRET, now).ok
    lu.on_server_contact(now + 60)
    assert lu.active_until(now + 61) is None
    assert store.agent_state().last_contact == now + 60
    assert not lu.status(now + 61).expired
