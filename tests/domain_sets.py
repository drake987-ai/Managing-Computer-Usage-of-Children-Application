"""Loaders for the safe test domain sets in ``tests/data`` (F2-3, F2-9, Phụ lục)."""

from __future__ import annotations

import csv
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

# Policy the block set is written for (see the header of domains_block_50.csv).
BLOCK_TEST_CATEGORIES: tuple[str, ...] = ("social", "games", "age_inappropriate")
BLOCK_TEST_DOMAINS: tuple[str, ...] = ("ogk-test.example",)


def load_rows(name: str) -> list[dict[str, str]]:
    text = (DATA_DIR / name).read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    return list(csv.DictReader(lines))


def block_50() -> list[dict[str, str]]:
    return load_rows("domains_block_50.csv")


def edu_20() -> list[dict[str, str]]:
    return load_rows("domains_edu_20.csv")


def ent_10() -> list[dict[str, str]]:
    return load_rows("domains_ent_10.csv")
