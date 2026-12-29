"""F2-3/F2-9: bộ tên miền kiểm thử theo Phụ lục — đúng số lượng, an toàn, khớp bảng phân loại."""

from __future__ import annotations

from collections import Counter

from app.core.domains import normalize_host, registrable_domain
from app.services.categories import is_emergency, is_reserved, load_categories
from tests.domain_sets import BLOCK_TEST_CATEGORIES, BLOCK_TEST_DOMAINS, block_50, edu_20, ent_10

CATEGORY_OF = {e.domain: e.category for e in load_categories()}


def _category(host: str) -> str | None:
    return CATEGORY_OF.get(registrable_domain(host))


def test_counts_follow_appendix() -> None:
    """F2-3, F2-9: Phụ lục: 50 miền cần chặn (MXH, game, DoH, mô phỏng), 20 giáo dục, 10 giải
    trí."""
    rows = block_50()
    assert len(rows) == 50
    groups = Counter(r["group"] for r in rows)
    assert groups["social"] >= 8 and groups["games"] >= 7
    assert groups["doh"] >= 5 and groups["simulated"] >= 10
    assert len(edu_20()) == 20
    assert len(ent_10()) == 10


def test_all_hosts_are_plain_unique_host_names() -> None:
    """NT2: chỉ tên miền thuần (không URL), không trùng lặp giữa các bộ."""
    hosts = [r["host"] for r in block_50() + edu_20() + ent_10()]
    assert all(normalize_host(h) == h for h in hosts)
    assert len(hosts) == len(set(hosts))


def test_simulated_hosts_use_only_reserved_test_names() -> None:
    """F2-9: miền "cần chặn" mô phỏng chỉ dùng .test/.example/.invalid — không có miền thật."""
    for r in block_50():
        if r["group"] == "simulated":
            assert is_reserved(r["host"]), r["host"]


def test_block_rules_agree_with_category_table() -> None:
    """F2-3: mỗi miền chặn theo nhóm thì nhóm đó có trong bảng phân loại và bị chặn."""
    for r in block_50():
        rule = r["rule"]
        if rule.startswith("category:"):
            expected = rule.split(":", 1)[1]
            assert expected in BLOCK_TEST_CATEGORIES
            assert _category(r["host"]) == expected, r["host"]
        elif rule == "domain":
            assert registrable_domain(r["host"]) in BLOCK_TEST_DOMAINS
        else:
            assert rule == "doh" and r["group"] == "doh"
        assert not is_emergency(r["host"]), r["host"]


def test_edu_hosts_are_never_in_a_blocked_group() -> None:
    """F2-3: 20 miền giáo dục thuộc nhóm education → 0 dương tính giả."""
    for r in edu_20():
        assert _category(r["host"]) == "education", r["host"]
        assert registrable_domain(r["host"]) not in BLOCK_TEST_DOMAINS


def test_entertainment_hosts_are_entertainment() -> None:
    """F2-4: giải trí phù hợp lứa tuổi nằm trong nhóm giải trí (mặc định 6–11 không chặn)."""
    for r in ent_10():
        assert _category(r["host"]) == "entertainment", r["host"]


def test_default_policy_6_11_does_not_block_entertainment() -> None:
    """F2-4: Phụ lục: giải trí phù hợp lứa tuổi không bị chính sách mặc định 6–11 chặn."""
    from app.services.policy import default_policy_body

    assert "entertainment" not in default_policy_body().categories_blocked
