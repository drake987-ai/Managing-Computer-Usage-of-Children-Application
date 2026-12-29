"""Agent local storage: SQLite cache/queue/counters/anchor + data folder ACL (F5-7, P-4)."""

from __future__ import annotations

import re
import sqlite3
import threading
from pathlib import Path

import pytest

from storage import (
    AgentStore,
    DataDir,
    StalePolicyError,
    StoreError,
    TimeAnchor,
    new_event,
    open_store,
    prepare_data_dir,
    resolve_data_dir,
)
from storage.store import SCHEMA_VERSION
from winapi.acl import SID_ADMINISTRATORS, SID_SYSTEM, SID_USERS, AclError, icacls_args
from winapi.fakes import FakeFolderAcl


@pytest.fixture
def store(tmp_path: Path) -> AgentStore:
    s = AgentStore(tmp_path / "agent.db")
    yield s
    s.close()


# -- data folder & ACL ---------------------------------------------------------------------


def test_default_data_dir_is_programdata() -> None:
    """F5-7: mặc định dữ liệu agent nằm ở %ProgramData%\\OpenGuardKids (không phải hồ sơ trẻ)."""
    d = resolve_data_dir({"ProgramData": r"D:\PD"})
    assert d.path == Path(r"D:\PD") / "OpenGuardKids"
    assert not d.dev
    assert d.db_path.name == "agent.db"


def test_env_override_is_dev_mode(tmp_path: Path) -> None:
    """F5-7: OGK_AGENT_DATA_DIR chỉ cho dev — bỏ qua ACL, không cần quyền admin."""
    d = resolve_data_dir({"OGK_AGENT_DATA_DIR": str(tmp_path / "x"), "ProgramData": "C:/PD"})
    assert d.dev and d.path == tmp_path / "x"
    acl = FakeFolderAcl()
    prepare_data_dir(d, acl)
    assert d.path.is_dir()
    assert acl.restricted == []


def test_production_dir_gets_acl(tmp_path: Path) -> None:
    """F5-7: thư mục thật được khóa chỉ SYSTEM & Administrators ghi."""
    d = DataDir(tmp_path / "OpenGuardKids", dev=False)
    acl = FakeFolderAcl()
    prepare_data_dir(d, acl)
    assert acl.restricted == [d.path]
    assert acl.private == [d.path / "private"]  # D-002: agent.db unreadable for children


def test_private_folder_acl_has_no_users() -> None:
    """D-002/F5-7: thư mục chứa agent.db (+ -wal/-shm) — trẻ không đọc được băm mở khóa."""
    from winapi.acl import icacls_private_args

    args = icacls_private_args(Path(r"C:\PD\OpenGuardKids\private"))
    assert "/inheritance:r" in args
    assert not any(SID_USERS in a for a in args)
    assert f"*{SID_SYSTEM}:(OI)(CI)F" in args and f"*{SID_ADMINISTRATORS}:(OI)(CI)F" in args


def test_legacy_db_moved_into_private_folder(tmp_path: Path) -> None:
    """F5-7, D-002: agent.db của bản P2-T1 (nằm ngoài) được chuyển vào thư mục private."""
    d = DataDir(tmp_path / "OGK", dev=True)
    d.path.mkdir()
    with AgentStore(d.path / "agent.db") as s:
        s.add_usage("2026-12-17", "daily", 42)
    prepare_data_dir(d)
    assert not (d.path / "agent.db").exists()
    with AgentStore(d.db_path) as s:
        assert s.usage("2026-12-17") == {"daily": 42}


def test_acl_failure_is_not_swallowed(tmp_path: Path) -> None:
    """F5-7: không khóa được thư mục → báo lỗi, không chạy tiếp với thư mục ghi được."""
    with pytest.raises(AclError):
        prepare_data_dir(DataDir(tmp_path / "d", dev=False), FakeFolderAcl(fail=True))


def test_icacls_args_protect_folder() -> None:
    """F5-7: DACL bảo vệ (bỏ kế thừa), admin/SYSTEM toàn quyền, Users chỉ đọc; dùng SID."""
    args = icacls_args(Path(r"C:\ProgramData\OpenGuardKids"))
    assert args[:3] == ["icacls", r"C:\ProgramData\OpenGuardKids", "/inheritance:r"]
    grants = [args[i + 1] for i, a in enumerate(args) if a == "/grant:r"]
    assert grants == [
        f"*{SID_SYSTEM}:(OI)(CI)F",
        f"*{SID_ADMINISTRATORS}:(OI)(CI)F",
        f"*{SID_USERS}:(OI)(CI)RX",
    ]


def test_open_store_in_dev_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F5-7: open_store dùng OGK_AGENT_DATA_DIR, tạo agent.db với schema hiện tại."""
    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(tmp_path / "data"))
    with open_store() as s:
        assert s.db_path == tmp_path / "data" / "private" / "agent.db"
    conn = sqlite3.connect(tmp_path / "data" / "private" / "agent.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert {"policy_cache", "event_queue", "counters", "time_anchor", "agent_state"} <= tables


def test_v1_database_migrates_to_v2(tmp_path: Path) -> None:
    """P-5: agent.db của bản cũ (schema v1) được nâng lên v2, giữ dữ liệu, có agent_state."""
    from storage.store import _SCHEMA_V1

    conn = sqlite3.connect(tmp_path / "a.db")
    conn.executescript(f"{_SCHEMA_V1} PRAGMA user_version = 1;")
    conn.execute("INSERT INTO counters VALUES ('2026-12-17', 'daily', 99)")
    conn.commit()
    conn.close()
    with AgentStore(tmp_path / "a.db") as s:
        assert s.usage("2026-12-17") == {"daily": 99}
        state = s.agent_state()
        assert state.last_contact is None and state.unlock_failures == 0
        assert s.update_agent_state(last_contact=5.0).last_contact == 5.0
        with pytest.raises(StoreError):
            s.update_agent_state(password="x")


def test_reopen_keeps_data(tmp_path: Path) -> None:
    """P-4: dữ liệu còn sau khi khởi động lại agent (migration không chạy lại)."""
    with AgentStore(tmp_path / "a.db") as s:
        s.add_usage("2026-12-17", "daily", 30)
    with AgentStore(tmp_path / "a.db") as s:
        assert s.usage("2026-12-17") == {"daily": 30}


def test_newer_schema_refused(tmp_path: Path) -> None:
    """P-4: agent.db từ bản agent mới hơn → từ chối thay vì làm hỏng dữ liệu."""
    conn = sqlite3.connect(tmp_path / "a.db")
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    conn.close()
    with pytest.raises(StoreError):
        AgentStore(tmp_path / "a.db")


# -- policy cache --------------------------------------------------------------------------


def test_policy_versions_only_move_forward(store: AgentStore) -> None:
    """F4-3: chỉ lưu version mới hơn; version lùi/trùng bị từ chối, giữ bản last-good."""
    assert store.latest_policy() is None
    store.save_policy(3, '{"version":3}', "sig3", 100.0)
    with pytest.raises(StalePolicyError):
        store.save_policy(3, '{"version":3,"x":1}', "other", 101.0)
    with pytest.raises(StalePolicyError):
        store.save_policy(2, '{"version":2}', "sig2", 102.0)
    latest = store.latest_policy()
    assert latest is not None and latest.version == 3 and latest.signature == "sig3"
    assert latest.document() == {"version": 3}


def test_policy_cache_keeps_two_versions(store: AgentStore) -> None:
    """P-4: giữ bản hiện tại + bản trước, xóa bản cũ hơn."""
    for v in (1, 2, 3, 4):
        store.save_policy(v, f'{{"version":{v}}}', f"s{v}", float(v))
    rows = store._conn.execute("SELECT version FROM policy_cache ORDER BY version").fetchall()
    assert [r[0] for r in rows] == [3, 4]


@pytest.mark.parametrize("bad", [0, -1, True, "5"])
def test_policy_version_must_be_positive_int(store: AgentStore, bad: object) -> None:
    """F4-3: version phải là số nguyên dương."""
    with pytest.raises(StoreError):
        store.save_policy(bad, "{}", "s", 1.0)  # type: ignore[arg-type]


# -- event queue ---------------------------------------------------------------------------


def test_event_queue_roundtrip_and_ack(store: AgentStore) -> None:
    """P-4: event vào queue theo thứ tự, xóa khi server xác nhận."""
    e1 = new_event(1765700000.0, "app_start", "minecraft.exe", 0, 42)
    e2 = new_event(1765700001.0, "blocked_domain", "example-blocked.test", 0, 42)
    store.enqueue_event(e1)
    store.enqueue_event(e2)
    assert store.pending_events() == [e1, e2]
    assert store.remove_events([e1["idempotency_key"]]) == 1
    assert store.pending_events() == [e2]
    assert store.pending_count() == 1


def test_enqueue_same_key_twice_is_idempotent(store: AgentStore) -> None:
    """P-4: cùng idempotency_key không tạo bản ghi trùng."""
    e = new_event(1765700000.0, "locked", "daily")
    store.enqueue_event(e)
    store.enqueue_event(e)
    assert store.pending_count() == 1


def test_queue_cap_drops_oldest(tmp_path: Path) -> None:
    """P-4: queue có giới hạn khi mất mạng lâu — bỏ event cũ nhất trước."""
    with AgentStore(tmp_path / "a.db", max_queue=3) as s:
        events = [new_event(1765700000.0 + i, "app_start", f"a{i}.exe") for i in range(5)]
        for e in events:
            s.enqueue_event(e)
        assert s.pending_events() == events[2:]


def test_pending_batch_limited_to_500(store: AgentStore) -> None:
    """P-4: lô upload tối đa 500 (giới hạn server)."""
    for i in range(510):
        store.enqueue_event(new_event(1765700000.0 + i, "app_stop", "a.exe", 1))
    assert len(store.pending_events(10_000)) == 500
    assert len(store.pending_events(7)) == 7


@pytest.mark.parametrize(
    "subject",
    ["https://example.test/a", "example.test/path", "a.test?q=1", "user@example.test", "a\nb", ""],
)
def test_event_subject_never_url(store: AgentStore, subject: str) -> None:
    """NT2/F3-1: subject chỉ là tên app hoặc tên miền — không URL, đường dẫn, query."""
    with pytest.raises(StoreError):
        store.enqueue_event(_raw(subject))
    assert store.pending_count() == 0


def _raw(subject: str) -> dict:
    return {
        "idempotency_key": "6f1c2b9e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
        "ts": 1765700000.0,
        "type": "domain_query",
        "subject": subject,
        "duration_sec": 0,
        "policy_id": None,
    }


def test_event_extra_fields_rejected(store: AgentStore) -> None:
    """F3-1/NT2: event chỉ có đúng các trường của lược đồ — không thêm tiêu đề cửa sổ, URL…"""
    e = _raw("example.test") | {"window_title": "x"}
    with pytest.raises(StoreError, match="extra"):
        store.enqueue_event(e)
    e = _raw("example.test")
    del e["policy_id"]
    with pytest.raises(StoreError, match="missing"):
        store.enqueue_event(e)


@pytest.mark.parametrize(
    "field,value",
    [
        ("type", "keystroke"),
        ("idempotency_key", "NOT-A-UUID"),
        ("ts", 0),
        ("duration_sec", -1),
        ("duration_sec", 1.5),
        ("policy_id", "42"),
    ],
)
def test_event_field_values_validated(store: AgentStore, field: str, value: object) -> None:
    """F3-1: type thuộc enum, key là UUID, ts/duration hợp lệ."""
    with pytest.raises(StoreError):
        store.enqueue_event(_raw("example.test") | {field: value})


def test_app_name_with_space_allowed(store: AgentStore) -> None:
    """F3-1: tên app có dấu cách (như server chấp nhận) vẫn hợp lệ."""
    store.enqueue_event(new_event(1765700000.0, "app_start", "My Game.exe"))
    assert store.pending_count() == 1


# -- counters ------------------------------------------------------------------------------


def test_counters_accumulate_per_day_and_bucket(store: AgentStore) -> None:
    """F1-1: bộ đếm cộng dồn theo ngày + nhóm."""
    assert store.add_usage("2026-12-17", "daily", 60) == 60
    assert store.add_usage("2026-12-17", "daily", 1.5) == 61.5
    store.add_usage("2026-12-17", "games", 30)
    store.add_usage("2026-12-18", "daily", 5)
    assert store.usage("2026-12-17") == {"daily": 61.5, "games": 30}
    assert store.usage("2026-12-18") == {"daily": 5}
    assert store.prune_counters("2026-12-18") == 2
    assert store.usage("2026-12-17") == {}


@pytest.mark.parametrize("day_key", ["17/12/2026", "2026-12-17T00", ""])
def test_counter_day_key_format(store: AgentStore, day_key: str) -> None:
    """M6: day_key dạng YYYY-MM-DD (tính từ giờ đã hiệu chỉnh)."""
    with pytest.raises(StoreError):
        store.add_usage(day_key, "daily", 1)


def test_negative_usage_rejected(store: AgentStore) -> None:
    """F1-1: không thể trừ giờ đã dùng."""
    with pytest.raises(StoreError):
        store.add_usage("2026-12-17", "daily", -10)


def test_concurrent_usage_updates(store: AgentStore) -> None:
    """F1-3: Bộ đếm an toàn khi nhiều luồng (tick, sync, IPC) cùng ghi."""

    def work() -> None:
        for _ in range(200):
            store.add_usage("2026-12-17", "daily", 1)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert store.usage("2026-12-17") == {"daily": 800}


# -- time anchor ---------------------------------------------------------------------------


def test_time_anchor_single_row(store: AgentStore) -> None:
    """M6: chỉ giữ mốc giờ server mới nhất."""
    assert store.time_anchor() is None
    store.save_time_anchor(TimeAnchor(1765700000.0, 100.0, 1765700005.0))
    store.save_time_anchor(TimeAnchor(1765700060.0, 160.0, 1765700065.0))
    assert store.time_anchor() == TimeAnchor(1765700060.0, 160.0, 1765700065.0)


# -- purge ---------------------------------------------------------------------------------


def test_purge_erases_activity_keeps_today_and_rules(store: AgentStore) -> None:
    """F3-4: purge_data xóa queue + bộ đếm ngày cũ; giữ bộ đếm hôm nay, policy, mốc giờ (D-021)."""
    store.enqueue_event(new_event(1765700000.0, "app_start", "a.exe"))
    store.add_usage("2026-12-16", "daily", 100)
    store.add_usage("2026-12-17", "daily", 50)
    store.save_policy(1, "{}", "s", 1.0)
    store.save_time_anchor(TimeAnchor(1.0, 2.0, 3.0))
    assert store.purge_activity("2026-12-17") == {"events": 1, "counters": 1}
    assert store.pending_count() == 0
    assert store.usage("2026-12-16") == {}
    assert store.usage("2026-12-17") == {"daily": 50}
    assert store.latest_policy() is not None
    assert store.time_anchor() is not None


# -- privacy doc ---------------------------------------------------------------------------

_AGENT_ROW = re.compile(r"^\|\s*agent · `([a-z_]+\.[a-z_]+)`\s*\|(.+)\|\s*$")


def test_privacy_doc_covers_every_agent_column(store: AgentStore) -> None:
    """F3-5/NT2: mọi cột của agent.db có dòng trong PRIVACY.md §4 (và ngược lại)."""
    doc = Path(__file__).resolve().parents[2] / "docs" / "PRIVACY.md"
    rows = {}
    for line in doc.read_text(encoding="utf-8").splitlines():
        if m := _AGENT_ROW.match(line):
            rows[m.group(1)] = [c.strip() for c in m.group(2).split("|")]
    tables = [
        r[0]
        for r in store._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    ]
    columns = {
        f"{t}.{c[1]}" for t in tables for c in store._conn.execute(f"PRAGMA table_info({t})")
    }
    assert set(rows) == columns
    assert all(len(cells) == 3 and all(cells) for cells in rows.values())
