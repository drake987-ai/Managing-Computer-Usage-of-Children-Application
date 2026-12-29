"""``python -m tools.bypass truoc|sau`` — see docs/phu-luc/THU_NGHIEM_MANG.md."""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import datetime
from pathlib import Path

from tools.acceptance import ROOT
from tools.bypass.checks import NAME, run

OUT = ROOT / "docs" / "measurements" / "m3" / "thu_nghiem.csv"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tools.bypass", description="Thử đường vòng mạng (M3)")
    parser.add_argument("phase", choices=("truoc", "sau"), help="trước / sau khi cài agent")
    parser.add_argument("--ip", help=f"địa chỉ IP của {NAME} (lệnh `truoc` in ra)")
    parser.add_argument("--proxy", help="proxy HTTP của nhóm, vd http://192.168.56.1:8888")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    attempts = run(args.ip, args.proxy)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    new = not args.out.exists()
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    with args.out.open("a", encoding="utf-8-sig" if new else "utf-8", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(("thoi_diem", "giai_doan", "ky_thuat", "vao_duoc", "chi_tiet"))
        for a in attempts:
            print(f"[{'VÀO ĐƯỢC' if a.works else 'KHÔNG VÀO ĐƯỢC'}] {a.technique}: {a.detail}")
            w.writerow((stamp, args.phase, a.technique, "có" if a.works else "không", a.detail))
    print(f"Đã ghi vào {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
