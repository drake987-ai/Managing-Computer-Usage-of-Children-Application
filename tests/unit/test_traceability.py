"""Keeps docs/TEST_MATRIX.md and the test suite in step (D-4)."""

from __future__ import annotations

import ast
import re
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "docs" / "TEST_MATRIX.md"
# Codes from the assignment only: D-1…D-11 are deliverables, D-001… are internal decisions.
CODE = re.compile(r"\b(?:F[1-5]-\d|P-[1-5]|NT[1-6]|CAM[1-4]|M[1-6]|D-\d{1,2}|LO[1-6])\b")
TEST_REF = re.compile(r"`(test_\w+\.py)::(test_\w+)`")
MANDATORY = (
    [f"F1-{i}" for i in range(1, 6)]
    + [f"F2-{i}" for i in (1, 2, 3, 4, 5, 9)]
    + [f"F3-{i}" for i in range(1, 6)]
    + [f"F4-{i}" for i in range(1, 5)]
    + [f"F5-{i}" for i in range(1, 10)]
    + [f"P-{i}" for i in range(1, 6)]
    + [f"NT{i}" for i in range(1, 7)]
)


@cache
def _tests(kind: str) -> dict[tuple[str, str], str]:
    """{(file name, test name): docstring} for tests/<kind>."""
    found: dict[tuple[str, str], str] = {}
    for path in (ROOT / "tests" / kind).glob("test_*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
                "test_"
            ):
                found[(path.name, node.name)] = ast.get_docstring(node) or ""
    return found


def test_every_test_names_a_requirement() -> None:
    """D-4: mỗi test ghi mã yêu cầu của đề trong docstring; ≥15 unit, ≥5 tích hợp."""
    unit, integration = _tests("unit"), _tests("integration")
    assert len(unit) >= 15 and len(integration) >= 5
    missing = [
        f"{file}::{name}"
        for (file, name), doc in {**unit, **integration}.items()
        if not CODE.search(doc)
    ]
    assert missing == []


def test_matrix_points_at_existing_tests() -> None:
    """D-4: mọi test nêu trong TEST_MATRIX.md đều tồn tại (đổi tên test phải sửa tài liệu)."""
    refs = TEST_REF.findall(MATRIX.read_text(encoding="utf-8"))
    known = _tests("unit").keys() | _tests("integration").keys()
    assert refs
    assert [r for r in refs if r not in known] == []


def test_matrix_has_a_row_for_every_mandatory_requirement() -> None:
    """D-4: mỗi yêu cầu bắt buộc có đúng một dòng trong TEST_MATRIX.md."""
    text = MATRIX.read_text(encoding="utf-8")
    rows = re.findall(r"^\| ([A-Z]+\d?-?\d*) \|", text, flags=re.MULTILINE)
    assert sorted(c for c in MANDATORY if rows.count(c) != 1) == []
