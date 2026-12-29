"""``python -m tools.bench lab|service`` — see docs/phu-luc/THU_NGHIEM_MANG.md."""

from __future__ import annotations

import argparse
import csv
import getpass
import os
import platform
import ssl
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from statistics import fmean

import httpx
import psutil

from tools.acceptance import ROOT
from tools.bench import charts, measure
from tools.bench.measure import percentile
from tools.bench.target import Target, log_in
from tray_ui.http_client import HttpServiceClient

SERIES = {
    "cpu_idle": ("CPU lúc rảnh", "% toàn máy"),
    "cpu_peak": ("CPU lúc cao điểm", "% toàn máy"),
    "ram_idle": ("RAM lúc rảnh", "MB"),
    "ram_peak": ("RAM lúc cao điểm", "MB"),
    "direct": ("DNS không qua agent", "ms"),
    "agent_new": ("DNS qua agent, hỏi lần đầu", "ms"),
    "agent_cached": ("DNS qua agent, hỏi lại", "ms"),
    "blocked": ("DNS qua agent, miền bị chặn", "ms"),
    "policy": ("Đổi chính sách → máy trẻ áp dụng", "ms"),
    "command": ("Lệnh khẩn → máy trẻ áp dụng", "ms"),
}


Data = dict[str, list[float]]


@contextmanager
def _ready(target: Target, warmup: float) -> Iterator[HttpServiceClient]:
    """The tray is running and the first scan of all programs is over."""
    client, icon = HttpServiceClient(target.data_dir), HttpServiceClient(target.data_dir)
    try:
        with measure.tray(icon):
            time.sleep(warmup)
            yield client
    finally:
        client.close()
        icon.close()


def _load_and_dns(target: Target, names: list[str], quiet: threading.Event | None = None) -> Data:
    print("Đo CPU/RAM lúc rảnh…")
    idle = measure.cpu_ram(target.pid)
    print(f"Đo CPU/RAM lúc cao điểm ({measure.PEAK_QPS} truy vấn DNS/giây)…")
    with measure.dns_load(target.dns):
        peak = measure.cpu_ram(target.pid)
    if quiet is not None:
        quiet.wait()
    else:  # the load above asked the same names: wait until the agent has forgotten them
        print(f"Chờ {measure.CACHE_SEC:.0f} giây để agent quên các tên miền vừa hỏi…")
        time.sleep(measure.CACHE_SEC)
    print("Đo độ trễ DNS…")
    return {
        "cpu_idle": [cpu for cpu, _ in idle],
        "cpu_peak": [cpu for cpu, _ in peak],
        "ram_idle": [ram for _, ram in idle],
        "ram_peak": [ram for _, ram in peak],
        **measure.dns_latency(target.dns, target.upstream, names),
    }


def _delays(target: Target, client: HttpServiceClient, *, commands: bool) -> Data:
    assert target.web is not None and target.child_id is not None
    print("Đo độ trễ dashboard → máy trẻ…")
    data = {"policy": measure.policy_latency(target.web, target.child_id, client)}
    if commands:
        data["command"] = measure.command_latency(target.web, target.child_id, client)
    return data


def run_lab() -> Data:
    """Two separate server + agent pairs at the same time: CPU is counted per process, so the
    delay test does not add to it. DNS timing starts after the delay test has ended."""

    from tools.bench.lab import lab  # needs the server's packages; `service` does not

    delays_done = threading.Event()

    def load() -> Data:
        with lab() as target, _ready(target, 10):
            names = [f"ten-mien-{i:03}.example" for i in range(200)]
            return _load_and_dns(target, names, delays_done)

    def delays() -> Data:
        try:
            with lab() as target, _ready(target, 5) as client:
                return _delays(target, client, commands=True)
        finally:
            delays_done.set()

    with ThreadPoolExecutor(2) as pool:
        first, second = pool.submit(load), pool.submit(delays)
        return first.result() | second.result()


def run_service(target: Target) -> Data:
    from tests.domain_sets import edu_20, ent_10

    with _ready(target, 5) as client:
        data = _load_and_dns(target, [r["host"] for r in edu_20() + ent_10()])
        if target.web is not None:
            data |= _delays(target, client, commands=False)
    return data


def write_results(out: Path, data: Data, method: str) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with (out / "mau_do.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(("phep_do", "don_vi", "lan_do", "gia_tri"))
        for key, values in data.items():
            name, unit = SERIES[key]
            w.writerows((name, unit, i, f"{v:.3f}") for i, v in enumerate(values, 1))
    rows = []
    for key, v in data.items():
        name, unit = SERIES[key]
        if not v:
            rows.append(f"| {name} | {unit} | 0 | — | — | — | — |")
            continue
        d = 0 if key in ("policy", "command") or key.startswith("ram") else 2
        cells = " | ".join(
            f"{x:.{d}f}".replace(".", ",")
            for x in (fmean(v), percentile(v, 50), percentile(v, 95), max(v))
        )
        rows.append(f"| {name} | {unit} | {len(v)} | {cells} |")
    stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")
    images = []
    if data.get("cpu_idle"):
        images.append(("cpu.svg", "CPU của agent"))
        (out / "cpu.svg").write_text(
            charts.lines(
                "CPU của agent lúc rảnh và lúc cao điểm",
                f"% CPU toàn máy, mỗi giây một mẫu; cao điểm = {measure.PEAK_QPS} truy vấn "
                "DNS mỗi giây",
                [("Rảnh", data["cpu_idle"]), ("Cao điểm", data["cpu_peak"])],
            ),
            encoding="utf-8",
        )
    dns = [
        (label, data[k])
        for k, label in (
            ("direct", "Không qua agent"),
            ("agent_new", "Qua agent, lần đầu"),
            ("agent_cached", "Qua agent, hỏi lại"),
            ("blocked", "Miền bị chặn"),
        )
        if data.get(k)
    ]
    if dns:
        images.append(("dns.svg", "Độ trễ DNS"))
        n = min(len(v) for _, v in dns)
        (out / "dns.svg").write_text(
            charts.bars("Độ trễ DNS có và không có agent", f"Ít nhất {n} mẫu mỗi loại", dns),
            encoding="utf-8",
        )
    delay = [
        (label, data[k])
        for k, label in (("policy", "Đổi chính sách"), ("command", "Lệnh cộng giờ"))
        if data.get(k)
    ]
    if delay:
        images.append(("do_tre.svg", "Độ trễ từ dashboard đến máy trẻ"))
        (out / "do_tre.svg").write_text(
            charts.dots(
                "Từ lúc phụ huynh bấm đến lúc máy trẻ áp dụng",
                "Mỗi chấm là một lần đo. Yêu cầu: chính sách 60 giây, lệnh khẩn 5 giây",
                delay,
            ),
            encoding="utf-8",
        )
    ram = psutil.virtual_memory().total / 2**30
    (out / "README.md").write_text(
        "\n".join(
            [
                "# Kết quả đo hiệu năng (M4)",
                "",
                f"Đo lúc {stamp}. {method}",
                "",
                f"Máy đo: Windows {platform.version()}, {psutil.cpu_count()} luồng CPU, "
                f"RAM {ram:.0f} GB, Python {platform.python_version()}.",
                "",
                "| Phép đo | Đơn vị | Số mẫu | Trung bình | p50 | p95 | Lớn nhất |",
                "|---|---|---|---|---|---|---|",
                *rows,
                "",
                *(f"![{alt}]({name})\n" for name, alt in images),
                "Số liệu từng mẫu: `mau_do.csv`. Cách đo: `docs/BaoCaoKyThuatMang.pdf` mục M4.",
                "",
            ]
        ),
        encoding="utf-8",
    )


def _installed(args: argparse.Namespace) -> Target:
    from storage import resolve_data_dir

    try:
        pid = psutil.win_service_get("OpenGuardKids").pid()
    except psutil.NoSuchProcess:
        pid = None
    if not pid:
        raise SystemExit("Service OpenGuardKids chưa chạy trên máy này.")
    web = None
    if args.server:
        context = ssl.create_default_context(cafile=str(args.ca_cert) if args.ca_cert else None)
        web = httpx.Client(base_url=args.server, verify=context, trust_env=False)
        password = os.environ.get("OGK_BENCH_PASSWORD") or getpass.getpass("Mật khẩu phụ huynh: ")
        log_in(web, args.email, password)
    return Target(
        pid,
        ("127.0.0.1", 53),
        (args.upstream, 53),
        resolve_data_dir().path,
        web,
        args.child_id,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tools.bench", description="Đo hiệu năng (M4)")
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("lab", help="server + agent tạm trên máy này; không khóa máy, không đổi DNS")
    vm = sub.add_parser("service", help="VM: đo service đã cài")
    vm.add_argument("--upstream", required=True, help="DNS gốc của máy (xem `dns status`)")
    vm.add_argument("--server", help="https://<IP server>:8443 — để đo độ trễ từ dashboard")
    vm.add_argument("--ca-cert", type=Path)
    vm.add_argument("--email")
    vm.add_argument("--child-id", type=int)
    parser.add_argument("--out", type=Path, help="thư mục kết quả")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if args.mode == "service" and args.server and not (args.email and args.child_id):
        parser.error("--server cần kèm --email và --child-id")
    out = args.out or ROOT / "docs" / "measurements" / f"m4-{args.mode}"

    if args.mode == "lab":
        data = run_lab()
        method = (
            "Server và agent chạy tạm trên cùng một máy, DNS gốc giả lập tại chỗ, "
            "nên chưa gồm thời gian truyền qua mạng."
        )
    else:
        target = _installed(args)
        try:
            data = run_service(target)
        finally:
            if target.web is not None:
                target.web.close()
        method = "Service đã cài trên máy ảo, DNS gốc và mạng thật."
    write_results(out, data, method)
    print((out / "README.md").read_text(encoding="utf-8"))
    print(f"Đã ghi vào {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
