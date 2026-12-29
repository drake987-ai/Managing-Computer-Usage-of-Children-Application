"""``python -m tools.resilience mang|may-chu|kill`` — see docs/phu-luc/THU_NGHIEM_MANG.md."""

from __future__ import annotations

import argparse
import csv
import secrets
import socket
import sys
from datetime import datetime
from pathlib import Path

from dnslib import RCODE

from tools.acceptance import ROOT
from tools.acceptance.dns_check import BLOCKED, addresses, udp_asker
from tools.resilience.observe import record
from tools.resilience.report import FILTER, LABEL, SERVER, SERVICE, WEB, summary

SCENARIOS = {
    "mang": "Mất mạng: tắt card mạng của máy ảo, chờ, bật lại",
    "may-chu": "Máy chủ dừng: dừng run_server.ps1, chờ, chạy lại",
    "kill": "Agent bị kill: tắt pythonservice.exe bằng tài khoản quản trị",
}
OUT = ROOT / "docs" / "measurements" / "m5"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tools.resilience", description="Đo chịu lỗi (M5)")
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--server", required=True, help="địa chỉ máy chủ, vd 192.168.56.1:8443")
    parser.add_argument("--minutes", type=float, default=15)
    parser.add_argument("--blocked", default="www.tiktok.com", help="một miền đang bị chặn")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    from storage import resolve_data_dir
    from tray_ui.http_client import HttpServiceClient, ServiceUnavailableError

    host, _, port = args.server.rpartition(":")
    data_dir = args.data_dir or resolve_data_dir().path
    ask = udp_asker("127.0.0.1", args.dns_port, timeout=5.0)
    up_client, snap_client = HttpServiceClient(data_dir), HttpServiceClient(data_dir)

    def service_up() -> bool:
        try:
            return bool(up_client.state()["enrolled"])
        except ServiceUnavailableError:
            return False

    def server_up() -> bool:
        try:
            socket.create_connection((host, int(port)), timeout=1.0).close()
        except OSError:
            return False
        return True

    def outside_up() -> bool:
        # A new name each time, so an answer the agent remembers cannot hide an outage.
        reply = ask(f"{secrets.token_hex(4)}.example.net")
        return reply is not None and reply.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN)

    def snapshot() -> tuple[float, int | None, float | None] | None:
        try:
            state, today = snap_client.state(), snap_client.today()
        except ServiceUnavailableError:
            return None
        return float(today["used_sec"]), state["policy_version"], state["last_contact_ago_sec"]

    lines: list[tuple[float, str, bool]] = []

    def changed(t: float, name: str, value: bool) -> None:
        lines.append((t, name, value))
        print(f"{t:7.1f}s  {LABEL[name]}: {'có' if value else 'KHÔNG'}", flush=True)

    print(f"{SCENARIOS[args.scenario]}.\nĐang quan sát tối đa {args.minutes:g} phút.")
    print("Bấm Ctrl+C khi mọi thứ đã trở lại bình thường.")
    probes = {
        SERVICE: service_up,
        FILTER: lambda: addresses(ask(args.blocked)) == [BLOCKED],
        WEB: outside_up,
        SERVER: server_up,
    }
    rec = record(probes, snapshot, args.minutes * 60, on_change=changed)
    rows = summary(rec, args.scenario)
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = args.out / f"{args.scenario}-{stamp}.csv"
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(("giay", "muc", "gia_tri"))
        w.writerows((f"{t:.1f}", LABEL[n], "có" if v else "không") for t, n, v in sorted(lines))
        w.writerows(("", what, value) for what, value in rows)
    print("\nTóm tắt")
    for what, value in rows:
        print(f"- {what}: {value}")
    print(f"Đã ghi vào {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
