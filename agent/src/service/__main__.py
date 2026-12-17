"""Agent command line: `python -m service enroll --server … --code … --ca-cert … --pin …`
and `python -m service dns apply|check|restore|status` (F2-7, [ADMIN]).

Run from an elevated prompt on the child's computer (the data folder is restricted to
SYSTEM/Administrators). Enrollment is the moment the parent's consent is recorded (P-1): the
parent created the one-time code on the dashboard.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

import httpx

from enforcer.dns_guard import BACKUP_NAME, DnsGuard, GuardReport, points_at_proxy
from storage import AgentStore, TimeAnchor, prepare_data_dir, resolve_data_dir
from sync.client import ApiError, check_server_url, enroll
from sync.credentials import CredentialStore
from sync.tls import PinMismatchError, check_ca_pin
from winapi.acl import AclError, FolderAcl, IcaclsFolderAcl
from winapi.dpapi import DpapiError, DpapiProtector, SecretProtector
from winapi.firewall import FirewallError, WindowsFirewall
from winapi.machine import fingerprint, machine_guid
from winapi.netdns import NetDnsError, WindowsNetDns


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def cmd_enroll(
    args: argparse.Namespace,
    *,
    env: dict[str, str] | None = None,
    protector: SecretProtector | None = None,
    acl: FolderAcl | None = None,
    http: httpx.Client | None = None,
    guid: Callable[[], str] = machine_guid,
) -> int:
    data_dir = resolve_data_dir(env if env is not None else dict(os.environ))
    acl = acl or IcaclsFolderAcl()
    check_server_url(args.server)
    ca_pem = Path(args.ca_cert).read_text(encoding="utf-8", errors="replace")
    check_ca_pin(ca_pem, args.pin)  # refuse a wrong CA file before any network traffic
    prepare_data_dir(data_dir, acl)
    creds_store = CredentialStore(
        data_dir.path, protector or DpapiProtector(), None if data_dir.dev else acl
    )
    if creds_store.exists() and not args.force:
        print("Máy này đã được ghép đôi. Thêm --force để ghép đôi lại.", file=sys.stderr)
        return 2
    mono = time.monotonic()
    creds, info = enroll(args.server, args.code, ca_pem, args.pin, fingerprint(guid()), http=http)
    creds_store.save(creds)
    with AgentStore(data_dir.db_path) as store:
        store.save_time_anchor(TimeAnchor(info.server_time, mono, time.time()))
    print(f"Đã ghép đôi. Mã thiết bị: {creds.device_id}")
    print(f"Luật hiện tại trên server: phiên bản {info.policy_version}")
    if data_dir.dev:
        print(f"(chế độ dev: dữ liệu ở {data_dir.path}, không khóa ACL)")
    return 0


def _print_report(report: GuardReport) -> None:
    for label, items in (
        ("Đã trỏ DNS về bộ lọc", report.applied),
        ("Phát hiện DNS bị đổi, đã đặt lại", report.reset),
        ("Đã khôi phục", report.restored),
    ):
        if items:
            print(f"{label}: {', '.join(items)}")
    for err in report.errors:
        print(f"Lỗi: {err}", file=sys.stderr)


def cmd_dns(
    args: argparse.Namespace,
    *,
    env: dict[str, str] | None = None,
    guard: DnsGuard | None = None,
) -> int:
    """F2-7 [ADMIN]: point adapters at the local proxy / check / restore on uninstall."""
    if guard is None:
        data_dir = resolve_data_dir(env if env is not None else dict(os.environ))
        data_dir.path.mkdir(parents=True, exist_ok=True)
        firewall = None if args.no_firewall else WindowsFirewall()
        guard = DnsGuard(WindowsNetDns(), data_dir.path / BACKUP_NAME, firewall)
    if args.action == "status":
        for a in guard.netdns.list_adapters():
            state = "bộ lọc" if points_at_proxy(a, guard.local) else "KHÔNG qua bộ lọc"
            print(f"{a.alias} (#{a.index}): {', '.join(a.servers) or '-'} → {state}")
        print(f"Upstream gốc: {', '.join(guard.original_upstreams()) or '(chưa sao lưu)'}")
        return 0
    if args.action == "apply":
        report = guard.apply(args.upstream or ())
    elif args.action == "check":
        report = guard.check()
    else:
        report = guard.restore()
    _print_report(report)
    return 1 if report.errors else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m service", description="OpenGuard Kids agent")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("enroll", help="ghép đôi máy này với tài khoản phụ huynh (P-1)")
    p.add_argument("--server", required=True, help="https://<máy chủ>:8443")
    p.add_argument("--code", required=True, help="mã 8 ký tự phụ huynh tạo trên dashboard")
    p.add_argument("--ca-cert", required=True, help="file ca.pem của CA lab")
    p.add_argument("--pin", required=True, help="SPKI pin của CA (make_lab_ca.py in ra)")
    p.add_argument("--force", action="store_true", help="ghép đôi lại máy đã ghép")
    d = sub.add_parser("dns", help="[ADMIN] trỏ DNS card mạng về bộ lọc cục bộ (F2-7)")
    d.add_argument("action", choices=("apply", "check", "restore", "status"))
    d.add_argument(
        "--upstream", action="append", help="DNS gốc cho luật tường lửa (mặc định: DNS cũ)"
    )
    d.add_argument("--no-firewall", action="store_true", help="không thêm luật chặn 53/853")
    return parser


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    args = build_parser().parse_args(argv)
    try:
        if args.command == "dns":
            return cmd_dns(args)
        return cmd_enroll(args)
    except PinMismatchError as exc:
        print(f"Từ chối: {exc}", file=sys.stderr)
    except ApiError as exc:
        print(f"Server từ chối ({exc.status} {exc.code}). Kiểm tra mã ghép đôi.", file=sys.stderr)
    except httpx.HTTPError as exc:
        print(f"Không kết nối được server an toàn: {exc}", file=sys.stderr)
    except (AclError, DpapiError, NetDnsError, FirewallError, OSError, ValueError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
