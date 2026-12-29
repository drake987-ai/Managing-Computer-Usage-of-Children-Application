"""F2-7/M3: giữ DNS của card mạng trỏ về proxy cục bộ; khôi phục đúng như cũ khi gỡ."""

from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path

import pytest

from enforcer.dns_guard import DnsGuard, points_at_proxy
from winapi import firewall, netdns
from winapi.fakes import FakeFirewall, FakeNetDns
from winapi.netdns import LOCAL_DNS, AdapterDns


def _adapters() -> list[AdapterDns]:
    return [
        AdapterDns(3, "Ethernet", ("192.168.1.1",), ("fec0:0:0:ffff::1",), static=False),
        AdapterDns(7, "Wi-Fi", ("1.1.1.1", "8.8.8.8"), (), static=True),
    ]


@pytest.fixture
def guard(tmp_path: Path) -> tuple[DnsGuard, FakeNetDns, FakeFirewall]:
    net, fw = FakeNetDns(_adapters()), FakeFirewall()
    return DnsGuard(net, tmp_path / "dns_backup.json", fw), net, fw


def test_apply_points_every_adapter_at_proxy_and_backs_up(guard) -> None:  # type: ignore[no-untyped-def]
    """F2-7: đặt DNS mọi card mạng → 127.0.0.1/::1, lưu cấu hình gốc, bật luật tường lửa."""
    g, net, fw = guard
    report = g.apply()
    assert sorted(report.applied) == ["Ethernet", "Wi-Fi"]
    assert all(points_at_proxy(a) for a in net.list_adapters())
    assert set(g.load_backup()) == {3, 7}
    assert g.original_upstreams() == ["192.168.1.1", "1.1.1.1", "8.8.8.8"]
    assert fw.upstreams == ["192.168.1.1", "1.1.1.1", "8.8.8.8"]


def test_manual_change_to_8888_is_detected_and_reset(guard) -> None:  # type: ignore[no-untyped-def]
    """F2-7: đổi DNS sang 8.8.8.8 bằng tay → guard phát hiện và đặt lại về proxy."""
    g, net, _ = guard
    g.apply()
    net.adapters[7] = AdapterDns(7, "Wi-Fi", ("8.8.8.8",), (), static=True)
    report = g.check()
    assert report.reset == ["Wi-Fi"]
    assert points_at_proxy(net.adapters[7])
    # The backup still holds the original, not the child's 8.8.8.8.
    assert g.load_backup()[7].ipv4 == ("1.1.1.1", "8.8.8.8")
    assert g.check().reset == []


def test_reapply_after_reboot_keeps_original_backup(guard) -> None:  # type: ignore[no-untyped-def]
    """F2-7: chạy apply lần 2 (khởi động lại) không ghi đè bản gốc bằng 127.0.0.1."""
    g, _, _ = guard
    g.apply()
    g.apply()
    assert g.load_backup()[3].ipv4 == ("192.168.1.1",)


def test_new_adapter_is_picked_up(guard) -> None:  # type: ignore[no-untyped-def]
    """F2-7: card mạng mới cắm (USB tethering) cũng bị trỏ về proxy và được sao lưu DNS cũ."""
    g, net, _ = guard
    g.apply()
    net.adapters[9] = AdapterDns(9, "USB tethering", ("10.0.0.1",), (), static=False)
    assert g.check().reset == ["USB tethering"]
    assert 9 in g.load_backup()


def test_restore_puts_back_static_and_dhcp(guard) -> None:  # type: ignore[no-untyped-def]
    """F4-5: gỡ cài đặt → card tĩnh lấy lại đúng DNS cũ, card DHCP về tự động, xóa luật."""
    g, net, fw = guard
    g.apply()
    report = g.restore()
    assert sorted(report.restored) == ["Ethernet", "Wi-Fi"] and report.errors == []
    assert net.adapters[7].ipv4 == ("1.1.1.1", "8.8.8.8")
    assert ("reset", 3) in net.calls
    assert fw.upstreams is None
    assert not g.backup_path.exists()


def test_errors_are_reported_not_raised(tmp_path: Path) -> None:
    """M5: không có quyền admin → báo lỗi từng card, không làm sập service."""
    g = DnsGuard(FakeNetDns(_adapters(), fail_set=True), tmp_path / "b.json")
    report = g.apply()
    assert report.applied == [] and len(report.errors) == 2


def test_points_at_proxy() -> None:
    """F2-7: có thêm DNS ngoài proxy (vd 8.8.8.8) thì không được coi là đã bảo vệ."""
    assert points_at_proxy(AdapterDns(1, "a", ("127.0.0.1",), ("::1",), True))
    assert not points_at_proxy(AdapterDns(1, "a", ("127.0.0.1", "8.8.8.8"), (), True))
    assert not points_at_proxy(AdapterDns(1, "a", (), (), False))


# --- argv builders (pure) -------------------------------------------------------------


def test_set_args_validate_and_quote() -> None:
    """F2-7: lệnh đổi DNS chỉ nhận địa chỉ IP hợp lệ (chống chèn lệnh PowerShell)."""
    argv = netdns.set_args(5, LOCAL_DNS)
    assert argv[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    assert argv[4] == (
        "Set-DnsClientServerAddress -InterfaceIndex 5 -ServerAddresses @('127.0.0.1','::1')"
    )
    with pytest.raises(ValueError):
        netdns.set_args(5, ("127.0.0.1'; Remove-Item C:\\ -Recurse; '",))
    with pytest.raises(ValueError):
        netdns.set_args(0, LOCAL_DNS)
    assert netdns.reset_args(5)[4].endswith("-InterfaceIndex 5 -ResetServerAddresses")


def test_parse_list_output_single_and_many() -> None:
    """F2-7: đọc danh sách card mạng khi PowerShell trả một đối tượng, mảng hoặc rỗng."""
    one = json.dumps({"index": 3, "alias": "Ethernet", "ipv4": ["192.168.1.1"], "ipv6": [],
                      "static": False})  # fmt: skip
    assert netdns.parse_list_output(one)[0].ipv4 == ("192.168.1.1",)
    assert netdns.parse_list_output("[]") == []
    dup = json.dumps([{"index": 1, "alias": "Wi-Fi", "ipv4": [], "ipv6": ["::1", "::1"]}])
    assert netdns.parse_list_output(dup)[0].ipv6 == ("::1",)


def test_complement_ranges_excludes_only_upstreams() -> None:
    """F2-7: luật tường lửa chặn 53/853 tới mọi địa chỉ trừ upstream của agent."""
    ranges = firewall.complement_ranges(["8.8.8.8", "1.1.1.1", "2001:db8::1"])

    def covered(ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        for r in ranges:
            lo, hi = (ipaddress.ip_address(x) for x in r.split("-"))
            if lo.version == a.version and lo <= a <= hi:
                return True
        return False

    assert not covered("8.8.8.8") and not covered("1.1.1.1") and not covered("2001:db8::1")
    for ip in ("0.0.0.1", "8.8.8.7", "8.8.8.9", "1.1.1.2", "255.255.255.255", "::", "2001:db8::2"):
        assert covered(ip), ip


def test_firewall_rule_args() -> None:
    """F2-7: luật tường lửa chặn DNS/DoT đi ra (cổng 53, 853) tới địa chỉ chỉ định."""
    argv = firewall.add_rule_args("UDP", ["192.168.1.1"])
    assert "dir=out" in argv and "action=block" in argv and "remoteport=53,853" in argv
    assert f"name={firewall.RULE_NAME}" in argv
    with pytest.raises(ValueError):
        firewall.add_rule_args("UDP", [])
    assert firewall.delete_rule_args()[-1] == f"name={firewall.RULE_NAME}"


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="cần Windows")
def test_real_list_adapters_reads_without_admin() -> None:
    """F2-7: đọc DNS card mạng thật (không cần admin) trả về dữ liệu hợp lệ."""
    adapters = netdns.WindowsNetDns().list_adapters()
    assert all(a.index > 0 and a.alias for a in adapters)


def test_cli_dns_apply_status_restore(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """F2-7: lệnh `python -m service dns …` dùng guard (fake) và in kết quả tiếng Việt."""
    from service.__main__ import build_parser, cmd_dns

    net = FakeNetDns(_adapters())
    g = DnsGuard(net, tmp_path / "b.json", FakeFirewall())
    assert cmd_dns(build_parser().parse_args(["dns", "apply"]), guard=g) == 0
    assert cmd_dns(build_parser().parse_args(["dns", "status"]), guard=g) == 0
    out = capsys.readouterr().out
    assert "Đã trỏ DNS về bộ lọc" in out and "Wi-Fi (#7): 127.0.0.1" in out
    assert cmd_dns(build_parser().parse_args(["dns", "restore"]), guard=g) == 0
    assert "Đã khôi phục" in capsys.readouterr().out
