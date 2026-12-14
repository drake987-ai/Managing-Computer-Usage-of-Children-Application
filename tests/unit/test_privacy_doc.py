"""docs/PRIVACY.md must document every database column (F3-5, NT2)."""

from __future__ import annotations

import re
from pathlib import Path

from app.db import models  # noqa: F401  (register tables)
from app.db.base import Base

PRIVACY_MD = Path(__file__).resolve().parents[2] / "docs" / "PRIVACY.md"
ROW = re.compile(r"^\|\s*`([a-z_]+\.[a-z_]+)`\s*\|(.+)\|\s*$")


def _documented() -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in PRIVACY_MD.read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if match:
            rows[match.group(1)] = [c.strip() for c in match.group(2).split("|")]
    return rows


def _columns() -> set[str]:
    return {f"{t.name}.{c.name}" for t in Base.metadata.sorted_tables for c in t.columns}


def test_every_model_column_is_documented() -> None:
    """F3-5: mọi cột trong models đều có dòng trong PRIVACY.md (thêm cột ⇒ cập nhật tài liệu)."""
    missing = _columns() - set(_documented())
    assert not missing, f"Cột chưa có trong docs/PRIVACY.md: {sorted(missing)}"


def test_no_stale_rows_in_privacy_doc() -> None:
    """F3-5: PRIVACY.md không mô tả cột không còn tồn tại (tài liệu khớp lược đồ)."""
    stale = set(_documented()) - _columns()
    assert not stale, f"PRIVACY.md mô tả cột không tồn tại: {sorted(stale)}"


def test_each_row_has_purpose_retention_audience() -> None:
    """F3-5: mỗi trường có đủ mục đích, thời hạn lưu, ai xem (không ô trống)."""
    for name, cells in _documented().items():
        assert len(cells) == 3 and all(cells), f"Dòng thiếu thông tin: {name}"
