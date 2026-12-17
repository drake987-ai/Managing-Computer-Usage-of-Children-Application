"""F4-4/NT5: policy diff for the audit log and child-friendly rendering."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from app.db.models import AuditLog
from app.services.audit import _describe, policy_changes


def _row(action: str, actor_type: str = "parent", **kw: Any) -> AuditLog:
    return AuditLog(
        id=1,
        ts=datetime(2026, 12, 17, tzinfo=UTC),
        actor_type=actor_type,
        actor_id="1",
        action=action,
        old_json=json.dumps(kw.get("old")) if kw.get("old") is not None else None,
        new_json=json.dumps(kw.get("new")) if kw.get("new") is not None else None,
    )


def test_policy_changes_only_lists_changed_rules() -> None:
    """F4-4: ghi giá trị cũ & mới của đúng những luật thay đổi (dạng đường dẫn phẳng)."""
    old = {"quota": {"weekday_min": 90, "weekend_min": 120}, "safesearch": True, "x": [1]}
    new = {"quota": {"weekday_min": 60, "weekend_min": 120}, "safesearch": True, "y": 2, "x": [1]}
    before, after = policy_changes(old, new)
    assert before == {"quota.weekday_min": 90, "y": None}
    assert after == {"quota.weekday_min": 60, "y": 2}


def test_policy_changes_identical_bodies_is_empty() -> None:
    """F4-4: không thay đổi → không có mục nào."""
    body = {"domains": {"block": ["a.test"], "allow": []}}
    assert policy_changes(body, body) == ({}, {})


def test_child_text_for_policy_change_is_plain_vietnamese() -> None:
    """NT5: trẻ đọc được thay đổi luật bằng câu ngắn, đúng giá trị cũ → mới."""
    row = _row("policy.create")
    old = {
        "version": 1,
        "changes": {
            "quota.weekday_min": 90,
            "domains.block": ["a.test"],
            "categories_blocked": [],
            "safesearch": True,
        },
    }
    new = {
        "version": 2,
        "changes": {
            "quota.weekday_min": 60,
            "domains.block": ["b.test"],
            "categories_blocked": ["games"],
            "safesearch": False,
        },
    }
    summary, details = _describe(row, old, new)
    assert summary == "Luật được cập nhật (phiên bản 2)."
    assert "Thời gian dùng máy ngày thường: 90 → 60 phút." in details
    assert "Thêm trang web bị chặn: b.test." in details
    assert "Bỏ chặn trang web: a.test." in details
    assert "Chặn thêm nhóm: trò chơi." in details
    assert "Tìm kiếm an toàn: tắt." in details


def test_child_text_for_first_policy_and_other_actions() -> None:
    """NT5: mọi loại thay đổi có câu mô tả; hành động lạ vẫn có câu chung."""
    assert _describe(_row("policy.create"), {}, {"version": 1})[0] == "Đặt luật đầu tiên cho em."
    assert _describe(_row("device.rename"), {"label": "A"}, {"label": "B"}) == (
        "Đổi tên máy tính.",
        ["A → B."],
    )
    assert _describe(_row("device.clock_tamper", "device"), {}, {})[0].startswith("Đồng hồ")
    assert _describe(_row("something.new"), {}, {})[0] == "Có một thay đổi."
