"""Agent command line: `python -m service enroll --server … --code … --ca-cert … --pin …`.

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

from storage import AgentStore, TimeAnchor, prepare_data_dir, resolve_data_dir
from sync.client import ApiError, check_server_url, enroll
from sync.credentials import CredentialStore
from sync.tls import PinMismatchError, check_ca_pin
from winapi.acl import AclError, FolderAcl, IcaclsFolderAcl
from winapi.dpapi import DpapiError, DpapiProtector, SecretProtector
from winapi.machine import fingerprint, machine_guid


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m service", description="OpenGuard Kids agent")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("enroll", help="ghép đôi máy này với tài khoản phụ huynh (P-1)")
    p.add_argument("--server", required=True, help="https://<máy chủ>:8443")
    p.add_argument("--code", required=True, help="mã 8 ký tự phụ huynh tạo trên dashboard")
    p.add_argument("--ca-cert", required=True, help="file ca.pem của CA lab")
    p.add_argument("--pin", required=True, help="SPKI pin của CA (make_lab_ca.py in ra)")
    p.add_argument("--force", action="store_true", help="ghép đôi lại máy đã ghép")
    return parser


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    args = build_parser().parse_args(argv)
    try:
        return cmd_enroll(args)
    except PinMismatchError as exc:
        print(f"Từ chối: {exc}", file=sys.stderr)
    except ApiError as exc:
        print(f"Server từ chối ({exc.status} {exc.code}). Kiểm tra mã ghép đôi.", file=sys.stderr)
    except httpx.HTTPError as exc:
        print(f"Không kết nối được server an toàn: {exc}", file=sys.stderr)
    except (AclError, DpapiError, OSError, ValueError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
