"""F2-4/F2-9/NT6: bảng phân loại tên miền và danh sách miễn chặn khẩn cấp."""

from __future__ import annotations

import json
from collections import Counter

import pytest

from app.db.models import CATEGORIES
from app.services.categories import (
    is_emergency,
    is_reserved,
    load_categories,
    load_emergency_allowlist,
    parse_allowlist,
    parse_categories,
    suffix_match,
)
from app.services.policy import DEFAULT_POLICY_PATH, default_policy_body

HEADER = "domain,category,source\n"


def test_category_table_has_at_least_200_entries_in_all_6_groups() -> None:
    """F2-4: bảng phân loại ≥200 mục, đủ 6 nhóm."""
    entries = load_categories()
    assert len(entries) >= 200
    counts = Counter(e.category for e in entries)
    assert set(counts) == set(CATEGORIES)
    assert all(n >= 10 for n in counts.values()), counts


def test_age_inappropriate_uses_only_simulated_domains() -> None:
    """F2-9: nhóm "không phù hợp lứa tuổi" chỉ chứa miền mô phỏng .test/.example/.invalid."""
    bad = [e.domain for e in load_categories() if e.category == "age_inappropriate"]
    assert bad and all(is_reserved(d) for d in bad)
    assert all(e.source == "simulated" for e in load_categories() if e.domain in bad)


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ("real-looking.com,age_inappropriate,simulated", "miền mô phỏng"),
        ("www.example.test,education,simulated", "cấp hai"),
        ("https://a.test,education,simulated", "cấp hai"),
        ("Hoc.test,education,simulated", "cấp hai"),
        ("hoc.test,news,simulated", "nhóm"),
        ("hoc.test,education,crawler", "nguồn"),
        ("hoc.test,education,manual", "không khớp"),
        ("hoc.test,education,simulated\nhoc.test,games,simulated", "trùng"),
    ],
)
def test_parse_categories_rejects_bad_rows(row: str, message: str) -> None:
    """F2-9/NT2: dòng sai định dạng, miền thật trong nhóm cấm, trùng lặp → từ chối."""
    with pytest.raises(ValueError, match=message):
        parse_categories(HEADER + row + "\n")


def test_parse_categories_skips_comments() -> None:
    """F2-4: đọc bảng phân loại, bỏ qua ghi chú và dòng trống."""
    entries = parse_categories(HEADER + "# ghi chú\n\nhoc.test,education,simulated\n")
    assert [e.domain for e in entries] == ["hoc.test"]


def test_emergency_allowlist_covers_111_and_school() -> None:
    """NT6: danh sách miễn chặn có tổng đài 111, cơ quan cứu hộ/y tế và cổng trường học."""
    allow = load_emergency_allowlist()
    assert {"tongdai111.vn", "moet.gov.vn", "truonghoc.example"} <= allow
    assert {"bocongan.gov.vn", "moh.gov.vn"} <= allow


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("tongdai111.vn", True),
        ("www.tongdai111.vn", True),
        ("tinhoc.truonghoc.example", True),
        ("faketongdai111.vn", False),
        ("tongdai111.vn.evil.test", False),
        ("youtube.com", False),
    ],
)
def test_is_emergency_matches_domain_and_all_subdomains(host: str, expected: bool) -> None:
    """NT6: khớp tên miền và mọi tên miền con, không khớp tên miền chỉ giống chuỗi."""
    assert is_emergency(host) is expected


def test_suffix_match_prefers_longest() -> None:
    """F2-3: khớp hậu tố tên miền, luật cụ thể nhất thắng."""
    assert suffix_match("a.b.hoc.test", {"hoc.test", "b.hoc.test"}) == "b.hoc.test"
    assert suffix_match("hoc.test", set()) is None


def test_emergency_domains_never_in_a_blockable_group() -> None:
    """NT6: miền khẩn cấp không nằm trong nhóm mạng xã hội/trò chơi/không phù hợp."""
    blockable = {"social", "games", "age_inappropriate", "entertainment"}
    for e in load_categories():
        if e.category in blockable:
            assert not is_emergency(e.domain), e.domain


def test_parse_allowlist_rejects_urls() -> None:
    """NT6, NT2: danh sách miễn chặn chỉ nhận tên miền, không nhận URL."""
    with pytest.raises(ValueError):
        parse_allowlist("https://tongdai111.vn\n")


def test_default_policy_6_11_blocks_inappropriate_and_is_valid() -> None:
    """F2-4: chính sách mặc định 6–11 hợp lệ và chặn nhóm không phù hợp lứa tuổi."""
    body = default_policy_body()
    assert "age_inappropriate" in body.categories_blocked
    raw = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    assert "emergency" not in json.dumps(raw)  # NT6 list is built in, never in a policy
