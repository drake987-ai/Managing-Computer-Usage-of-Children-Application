"""F2-3/F2-4/NT4/NT6: quyết định lọc DNS thuần trên agent."""

from __future__ import annotations

import pytest

from app.core import domains as server_domains
from app.services import categories as server_categories
from dns_proxy import hosts
from dns_proxy.rules import (
    CATEGORIES_PATH,
    EMERGENCY_ALLOWLIST_PATH,
    Action,
    DomainRules,
    load_categories,
)
from tests.domain_sets import BLOCK_TEST_CATEGORIES, BLOCK_TEST_DOMAINS, block_50, edu_20

SET_BY = "Mẹ Lan"


def _rules(**body: object) -> DomainRules:
    return DomainRules.from_policy(body, SET_BY)


def _test_policy() -> DomainRules:
    return _rules(
        domains={"block": list(BLOCK_TEST_DOMAINS), "allow": []},
        categories_blocked=list(BLOCK_TEST_CATEGORIES),
    )


def test_agent_data_is_a_copy_of_server_data() -> None:
    """F2-4/NT6: bảng phân loại + danh sách miễn chặn của agent trùng bản của server."""
    assert CATEGORIES_PATH.read_bytes() == server_categories.CATEGORIES_PATH.read_bytes()
    assert (
        EMERGENCY_ALLOWLIST_PATH.read_bytes()
        == server_categories.EMERGENCY_ALLOWLIST_PATH.read_bytes()
    )


def test_registrable_domain_matches_server() -> None:
    """F3-1: agent và server rút gọn tên miền cấp hai giống nhau."""
    assert hosts.MULTI_LABEL_SUFFIXES == server_domains.MULTI_LABEL_SUFFIXES
    for row in block_50() + edu_20():
        h = row["host"]
        assert hosts.registrable_domain(h) == server_domains.registrable_domain(h)


def test_block_set_without_doh_is_fully_blocked() -> None:
    """F2-3: mọi miền MXH/game/mô phỏng trong bộ 50 bị chặn (DoH: P3-T5)."""
    rules = _test_policy()
    rows = [r for r in block_50() if r["rule"] != "doh"]
    blocked = [r["host"] for r in rows if rules.decide(r["host"]).action is Action.BLOCK]
    assert len(blocked) == len(rows)


def test_education_set_has_zero_false_positives() -> None:
    """F2-3: 0 dương tính giả trên 20 miền giáo dục."""
    rules = _test_policy()
    wrong = [r["host"] for r in edu_20() if rules.decide(r["host"]).action is Action.BLOCK]
    assert wrong == []


@pytest.mark.parametrize(
    "host", ["roblox.com", "www.roblox.com", "a.b.c.roblox.com", "ROBLOX.com".lower()]
)
def test_block_covers_domain_and_every_subdomain(host: str) -> None:
    """F2-3: chặn tên miền và toàn bộ tên miền con."""
    assert _rules(domains={"block": ["roblox.com"]}).decide(host).action is Action.BLOCK


def test_lookalike_names_are_not_blocked() -> None:
    """F2-3: không chặn nhầm miền chỉ giống chuỗi (notroblox.com, roblox.com.test)."""
    rules = _rules(domains={"block": ["roblox.com"]})
    assert rules.decide("notroblox.com").action is Action.ALLOW
    assert rules.decide("roblox.com.hoc.test").action is Action.ALLOW


def test_emergency_allowlist_beats_every_rule() -> None:
    """NT6: miền khẩn cấp luôn được phép, kể cả khi PH chặn cả miền hay cả nhóm."""
    rules = _rules(
        domains={"block": ["tongdai111.vn", "gov.vn", "truonghoc.example"]},
        categories_blocked=["education", "uncategorized"],
    )
    for host in ("tongdai111.vn", "www.tongdai111.vn", "moet.gov.vn", "lop5.truonghoc.example"):
        v = rules.decide(host)
        assert (v.action, v.rule) == (Action.ALLOW, "emergency"), host


def test_most_specific_parent_rule_wins() -> None:
    """F2-3: allow cụ thể hơn thắng block rộng hơn, và ngược lại."""
    rules = _rules(domains={"block": ["example.test", "x.hoc.example.test"],
                            "allow": ["hoc.example.test"]})  # fmt: skip
    assert rules.decide("www.example.test").action is Action.BLOCK
    assert rules.decide("hoc.example.test").action is Action.ALLOW
    assert rules.decide("a.hoc.example.test").action is Action.ALLOW
    assert rules.decide("x.hoc.example.test").action is Action.BLOCK


def test_parent_allow_overrides_blocked_category() -> None:
    """F2-4: PH cho phép riêng một miền trong nhóm đang chặn."""
    rules = _rules(domains={"allow": ["chess.com"]}, categories_blocked=["games"])
    assert rules.decide("www.chess.com").action is Action.ALLOW
    assert rules.decide("www.roblox.com").action is Action.BLOCK


def test_block_reason_names_group_and_who_set_it() -> None:
    """NT4: lý do chặn có nhóm và người đặt luật, chỉ nêu tên miền cấp hai."""
    v = _rules(categories_blocked=["social"]).decide("m.facebook.com")
    assert v.reason is not None and v.reason.set_by == SET_BY
    assert "mạng xã hội" in v.reason.message and SET_BY in v.reason.message
    assert v.domain == "facebook.com" and "m.facebook.com" not in v.reason.message
    v = _rules(domains={"block": ["hoc.test"]}).decide("a.hoc.test")
    assert v.reason is not None and v.reason.code == "domain_rule"


def test_default_policy_6_11_blocks_social_not_education() -> None:
    """F2-4: chính sách mặc định 6–11 chặn MXH + không hợp lứa tuổi, không chặn học tập."""
    import json

    from app.services.policy import DEFAULT_POLICY_PATH

    rules = _rules(**json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8")))
    assert rules.decide("www.tiktok.com").action is Action.BLOCK
    assert rules.decide("khong-phu-hop-01.test").action is Action.BLOCK
    assert rules.decide("vi.wikipedia.org").action is Action.ALLOW
    assert rules.decide("www.youtubekids.com").action is Action.ALLOW


def test_no_policy_yet_blocks_nothing() -> None:
    """F2-3: chưa có chính sách → chưa chặn tên miền nào."""
    assert DomainRules.emergency_only().decide("www.tiktok.com").action is Action.ALLOW
    assert len(load_categories()) >= 200


def test_unknown_category_names_in_policy_are_ignored() -> None:
    """F2-4: nhóm lạ và URL trong chính sách bị bỏ qua, nhóm hợp lệ vẫn áp dụng."""
    rules = _rules(categories_blocked=["social", "bogus"], domains={"block": ["https://x"]})
    assert rules.blocked_categories == frozenset({"social"})
    assert rules.block == frozenset()


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("www.google.com", "forcesafesearch.google.com"),
        ("www.google.com.vn", "forcesafesearch.google.com"),
        ("www.bing.com", "strict.bing.com"),
        ("www.youtube.com", "restrict.youtube.com"),
        ("m.youtube.com", "restrict.youtube.com"),
        ("youtubei.googleapis.com", "restrict.youtube.com"),
        ("duckduckgo.com", "safe.duckduckgo.com"),
    ],
)
def test_safesearch_maps_search_hosts_to_strict_cname(host: str, target: str) -> None:
    """F2-5: Google→forcesafesearch, Bing→strict, YouTube→restrict, DuckDuckGo→safe."""
    v = _rules(safesearch=True).decide(host)
    assert (v.action, v.target) == (Action.SAFESEARCH, target)


def test_safesearch_leaves_other_hosts_and_respects_switch() -> None:
    """F2-5: chỉ đổi đúng host tìm kiếm (mail.google.com vẫn bình thường); tắt → không đổi."""
    on = _rules(safesearch=True)
    assert on.decide("mail.google.com").action is Action.ALLOW
    assert on.decide("docs.google.com").action is Action.ALLOW
    assert _rules(safesearch=False).decide("www.google.com").action is Action.ALLOW


def test_blocked_beats_safesearch_and_allow_keeps_it() -> None:
    """F2-5: YouTube bị chặn vẫn chặn; YouTube được PH cho phép vẫn có Restricted Mode."""
    blocked = _rules(safesearch=True, domains={"block": ["youtube.com"]})
    assert blocked.decide("www.youtube.com").action is Action.BLOCK
    allowed = _rules(safesearch=True, domains={"allow": ["youtube.com"]})
    assert allowed.decide("www.youtube.com").action is Action.SAFESEARCH


def test_full_block_50_with_doh_is_at_least_95_percent() -> None:
    """F2-3/F2-6: bộ 50 miền (gồm 8 điểm cuối DoH) bị chặn ≥95%."""
    rules = _rules(
        domains={"block": list(BLOCK_TEST_DOMAINS)},
        categories_blocked=list(BLOCK_TEST_CATEGORIES),
        doh_block=True,
    )
    rows = block_50()
    blocked = sum(rules.decide(r["host"]).action is Action.BLOCK for r in rows)
    assert len(rows) == 50 and blocked / len(rows) >= 0.95


def test_doh_endpoints_blocked_only_when_switch_on() -> None:
    """F2-6: chặn điểm cuối DoH khi doh_block bật; không chặn trang chủ google.com/quad9."""
    on, off = _rules(doh_block=True), _rules(doh_block=False)
    for host in ("dns.google", "mozilla.cloudflare-dns.com", "dns.quad9.net", "dns.nextdns.io"):
        v = on.decide(host)
        assert v.action is Action.BLOCK and v.reason and v.reason.code == "doh", host
        assert off.decide(host).action is Action.ALLOW
    assert on.decide("www.google.com").action is not Action.BLOCK
    assert on.decide("www.quad9.net").action is Action.ALLOW


def test_doh_canary_is_nxdomain() -> None:
    """F2-6: canary use-application-dns.net → NXDOMAIN (Firefox tự tắt DoH)."""
    assert _rules(doh_block=True).decide("use-application-dns.net").action is Action.NXDOMAIN
    assert _rules(doh_block=False).decide("use-application-dns.net").action is Action.ALLOW


def test_browser_policy_files_disable_doh() -> None:
    """F2-6: file .reg tắt DoH cho Chrome/Edge/Firefox, có bản gỡ tương ứng."""
    from pathlib import Path

    scripts = Path(__file__).resolve().parents[2] / "agent" / "scripts"
    on = (scripts / "browser_policies.reg").read_text(encoding="utf-8")
    off = (scripts / "browser_policies_remove.reg").read_text(encoding="utf-8")
    assert on.startswith("Windows Registry Editor Version 5.00")
    for key in (r"Policies\Google\Chrome]", r"Policies\Microsoft\Edge]"):
        assert key + '\n"DnsOverHttpsMode"="off"' in on
        assert key + '\n"DnsOverHttpsMode"=-' in off
    assert r"Mozilla\Firefox\DNSOverHTTPS]" + '\n"Enabled"=dword:00000000' in on
    assert r"[-HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS]" in off


def test_browser_policy_files_are_ascii() -> None:
    """F2-6: reg.exe đọc file không BOM → chỉ dùng ASCII."""
    from pathlib import Path

    scripts = Path(__file__).resolve().parents[2] / "agent" / "scripts"
    for name in ("browser_policies.reg", "browser_policies_remove.reg"):
        (scripts / name).read_bytes().decode("ascii")


def test_domain_keyword_block_respects_allow_and_emergency() -> None:
    """NT2/NT4/NT6: từ khóa chặn theo hostname; miền luôn cho phép và NT6 luôn thắng."""
    rules = _rules(
        domains={
            "keywords": ["bet", "casino", "xoso"],
            "allow": ["alphabet.example"],
        }
    )
    v = rules.decide("www.win-casino-demo.test")
    assert v.action is Action.BLOCK and v.rule == "domain_keyword"
    assert v.reason is not None and "casino" in v.reason.message
    assert rules.decide("casino.freehost.test").action is Action.BLOCK
    assert rules.decide("xoso-demo.test").action is Action.BLOCK
    # Explicit allowlist overrides keyword match
    assert rules.decide("alphabet.example").action is Action.ALLOW
    # NT6 emergency allowlist always wins
    assert rules.decide("tongdai111.vn").action is Action.ALLOW
