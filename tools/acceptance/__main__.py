"""``python -m tools.acceptance auto|dns|watch`` — see docs/phu-luc/NGHIEM_THU.md."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tools.acceptance import ROOT
from tools.acceptance.report import Result, append_csv, exit_code, show

DEFAULT_CSV = ROOT / "docs" / "measurements" / "nghiem_thu.csv"


def _watch(minutes: float) -> list[Result]:
    from storage import resolve_data_dir
    from tools.acceptance.watch import observe, summarize
    from tray_ui.http_client import HttpServiceClient
    from winapi.activity import WindowsActivityProbe

    print(f"Đang quan sát {minutes:g} phút. Cứ dùng máy bình thường, đừng đóng cửa sổ này.")
    client = HttpServiceClient(resolve_data_dir().path)
    try:
        return summarize(observe(client, WindowsActivityProbe(), minutes * 60))
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tools.acceptance", description="Nghiệm thu F1/F2")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="tệp kết quả (ghi nối tiếp)")
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("auto", help="chạy trên mọi máy, không cần admin, không khóa máy")
    dns = sub.add_parser("dns", help="VM: hỏi bộ lọc DNS đang chạy")
    dns.add_argument("--server", default="127.0.0.1")
    dns.add_argument("--port", type=int, default=53)
    watch = sub.add_parser("watch", help="VM: quan sát service đang chạy trong phiên của trẻ")
    watch.add_argument("--minutes", type=float, default=60)
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    from tray_ui.http_client import ServiceUnavailableError

    try:
        if args.mode == "auto":
            from tools.acceptance.auto import run_auto

            results = run_auto()
        elif args.mode == "dns":
            from tools.acceptance.dns_check import check_dns, udp_asker

            results = check_dns(udp_asker(args.server, args.port), "bộ lọc DNS của service trên VM")
        else:
            results = _watch(args.minutes)
    except ServiceUnavailableError as exc:
        print(f"Không đo được: {exc}", file=sys.stderr)
        return 2
    show(results)
    append_csv(args.csv, args.mode, results)
    print(f"Đã ghi vào {args.csv}")
    return exit_code(results)


if __name__ == "__main__":
    raise SystemExit(main())
