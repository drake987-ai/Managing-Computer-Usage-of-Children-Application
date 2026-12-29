"""One line per criterion: what was required, what was measured, pass / fail / not measured."""

from __future__ import annotations

import csv
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

LABEL = {True: "ĐẠT", False: "KHÔNG ĐẠT", None: "CHƯA ĐỦ DỮ LIỆU"}
HEADER = ("thoi_diem", "che_do", "ma", "tieu_chi", "ket_qua_do", "ket_luan", "cach_do")


@dataclass(frozen=True)
class Result:
    code: str  # requirement code, e.g. "F1-1"
    target: str
    measured: str
    passed: bool | None
    method: str


def show(results: Iterable[Result]) -> None:
    for r in results:
        print(f"[{LABEL[r.passed]}] {r.code} — {r.target}")
        print(f"    Đo được: {r.measured}")
        print(f"    Cách đo: {r.method}")


def append_csv(path: Path, mode: str, results: Iterable[Result]) -> None:
    """Adds rows, so earlier runs stay as evidence. No computer or user names are written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    with path.open("a", encoding="utf-8-sig" if new else "utf-8", newline="") as f:
        out = csv.writer(f)
        if new:
            out.writerow(HEADER)
        for r in results:
            out.writerow((stamp, mode, r.code, r.target, r.measured, LABEL[r.passed], r.method))


def exit_code(results: Iterable[Result]) -> int:
    return 0 if all(r.passed is True for r in results) else 1
