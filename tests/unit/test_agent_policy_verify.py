"""Agent-side policy verification: Ed25519, version monotonic, last-good kept (F4-3, P-4)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.signing import public_key_b64, sign_document
from engine.policy_model import PolicyRejected, verify_signed_policy
from storage import AgentStore
from sync.policy import PolicyKeeper

BODY = json.loads(
    (Path(__file__).resolve().parents[2] / "server/app/data/default_policy_6_11.json").read_text(
        encoding="utf-8"
    )
)
CHILD = 7


@pytest.fixture(scope="module")
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def vk(key: Ed25519PrivateKey) -> str:
    return public_key_b64(key)


def signed(key: Ed25519PrivateKey, version: int, child_id: int = CHILD, **body: Any) -> dict:
    doc = {
        "policy_id": 100 + version,
        "version": version,
        "child_id": child_id,
        "issued_at": "2026-12-17T08:00:00Z",
        "set_by": "Mẹ Lan",
        "body": copy.deepcopy(BODY) | body,
    }
    return doc | {"sig": sign_document(key, doc)}


@pytest.fixture
def store(tmp_path: Path) -> AgentStore:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


# -- pure verification ---------------------------------------------------------------------


def test_server_signed_policy_verifies(key: Ed25519PrivateKey, vk: str) -> None:
    """F4-3: agent kiểm được chữ ký Ed25519 do server tạo (cùng canonical JSON, có tiếng Việt)."""
    p = verify_signed_policy(signed(key, 3), vk, CHILD)
    assert (p.version, p.policy_id, p.set_by) == (3, 103, "Mẹ Lan")
    assert p.body["quota"]["weekday_min"] == 90


@pytest.mark.parametrize(
    "tamper",
    [
        lambda d: d["body"]["quota"].__setitem__("weekday_min", 600),
        lambda d: d.__setitem__("version", 99),
        lambda d: d.__setitem__("set_by", "Ai đó"),
        lambda d: d["body"].__setitem__("paused_until", "2099-01-01T00:00:00Z"),
        lambda d: d.__setitem__("extra", 1),
        lambda d: d.__setitem__("sig", d["sig"][:-4] + "AAAA"),
        lambda d: d.__setitem__("sig", "not base64!"),
    ],
)
def test_tampered_policy_rejected(key: Ed25519PrivateKey, vk: str, tamper: Any) -> None:
    """F4-3: sửa bất kỳ trường nào (hạn mức, version, người đặt, chữ ký) → từ chối."""
    doc = signed(key, 3)
    tamper(doc)
    with pytest.raises(PolicyRejected) as exc:
        verify_signed_policy(doc, vk, CHILD)
    assert exc.value.reason == "bad_signature"


def test_policy_signed_by_other_key_rejected(key: Ed25519PrivateKey, vk: str) -> None:
    """F4-3: luật ký bằng khóa khác (server giả) → từ chối."""
    other = Ed25519PrivateKey.generate()
    with pytest.raises(PolicyRejected, match="bad_signature"):
        verify_signed_policy(signed(other, 3), vk, CHILD)


def test_policy_for_other_child_rejected(key: Ed25519PrivateKey, vk: str) -> None:
    """F4-1/F4-3: luật hợp lệ nhưng của trẻ khác → không áp dụng trên máy này."""
    with pytest.raises(PolicyRejected) as exc:
        verify_signed_policy(signed(key, 3, child_id=8), vk, CHILD)
    assert exc.value.reason == "wrong_child"


def test_no_verify_key_fails_closed(key: Ed25519PrivateKey) -> None:
    """F4-3: chưa có khóa kiểm chữ ký → từ chối mọi luật (không tin mù)."""
    with pytest.raises(PolicyRejected) as exc:
        verify_signed_policy(signed(key, 1), None, CHILD)
    assert exc.value.reason == "no_verify_key"


def test_missing_fields_rejected(key: Ed25519PrivateKey, vk: str) -> None:
    """F4-3/NT4: tài liệu thiếu trường (vd không có người đặt luật) → từ chối."""
    doc = signed(key, 3)
    del doc["set_by"]
    with pytest.raises(PolicyRejected) as exc:
        verify_signed_policy(doc, vk, CHILD)
    assert exc.value.reason == "malformed"


# -- PolicyKeeper (last-good) --------------------------------------------------------------


def test_keeper_accepts_newer_rejects_older(
    key: Ed25519PrivateKey, vk: str, store: AgentStore
) -> None:
    """F4-3: chỉ nhận version mới hơn; version lùi/trùng bị từ chối, giữ bản đang dùng."""
    keeper = PolicyKeeper(store, vk, CHILD, clock=lambda: 500.0)
    assert keeper.current is None and keeper.version == 0
    keeper.offer(signed(key, 2))
    assert keeper.version == 2 and keeper.received_at == 500.0
    for v in (2, 1):
        with pytest.raises(PolicyRejected) as exc:
            keeper.offer(signed(key, v))
        assert exc.value.reason == "stale_version"
    assert keeper.version == 2
    keeper.offer(signed(key, 5))
    assert keeper.version == 5 and keeper.last_rejection is None


def test_keeper_keeps_last_good_on_tamper(
    key: Ed25519PrivateKey, vk: str, store: AgentStore
) -> None:
    """F4-3: luật mới bị sửa → từ chối, vẫn áp luật cũ, ghi lý do để báo."""
    keeper = PolicyKeeper(store, vk, CHILD)
    keeper.offer(signed(key, 2))
    bad = signed(key, 3)
    bad["body"]["quota"]["weekday_min"] = 999
    with pytest.raises(PolicyRejected):
        keeper.offer(bad)
    assert keeper.version == 2
    assert keeper.last_rejection is not None and keeper.last_rejection.reason == "bad_signature"
    assert store.latest_policy().version == 2


def test_cache_survives_restart(key: Ed25519PrivateKey, vk: str, tmp_path: Path) -> None:
    """P-4: khởi động lại (mất mạng) → dùng luật đã ký trong cache, kiểm lại chữ ký."""
    with AgentStore(tmp_path / "a.db") as s:
        PolicyKeeper(s, vk, CHILD, clock=lambda: 42.0).offer(signed(key, 4))
    with AgentStore(tmp_path / "a.db") as s:
        keeper = PolicyKeeper(s, vk, CHILD)
        assert keeper.version == 4 and keeper.received_at == 42.0
        assert keeper.current.set_by == "Mẹ Lan"


def test_cache_edited_on_disk_falls_back(
    key: Ed25519PrivateKey, vk: str, store: AgentStore
) -> None:
    """F4-3: bản cache bị sửa trực tiếp trong agent.db → bỏ qua, dùng bản last-good trước đó."""
    keeper = PolicyKeeper(store, vk, CHILD)
    keeper.offer(signed(key, 1))
    keeper.offer(signed(key, 2))
    row = store.latest_policy()
    edited = row.body_json.replace('"weekday_min":90', '"weekday_min":900')
    assert edited != row.body_json
    store._conn.execute("UPDATE policy_cache SET body_json = ? WHERE version = 2", (edited,))
    reloaded = PolicyKeeper(store, vk, CHILD)
    assert reloaded.version == 1
    assert reloaded.last_rejection.reason == "bad_signature"


def test_forged_high_version_in_cache_does_not_block_updates(
    key: Ed25519PrivateKey, vk: str, store: AgentStore
) -> None:
    """F4-3: dòng cache giả version 999 bị loại khi khởi động → bản thật v3 vẫn nhận được."""
    PolicyKeeper(store, vk, CHILD).offer(signed(key, 2))
    store.save_policy(999, json.dumps({"version": 999}), "Zm9yZ2Vk", 1.0)
    keeper = PolicyKeeper(store, vk, CHILD)
    assert keeper.version == 2
    keeper.offer(signed(key, 3))
    assert [p.version for p in store.cached_policies()] == [3, 2]


def test_corrupt_cache_row_ignored(key: Ed25519PrivateKey, vk: str, store: AgentStore) -> None:
    """P-4: dòng cache hỏng (không phải JSON) không làm agent crash."""
    store.save_policy(1, "{not json", "c2ln", 1.0)
    keeper = PolicyKeeper(store, vk, CHILD)
    assert keeper.current is None and keeper.last_rejection.reason == "malformed"
