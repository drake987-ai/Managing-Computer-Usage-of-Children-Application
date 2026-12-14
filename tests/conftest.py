"""Shared pytest fixtures and marker handling for OpenGuard Kids."""

from __future__ import annotations

import sys

import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip tests marked `windows` when not running on Windows."""
    if sys.platform == "win32":
        return
    skip_windows = pytest.mark.skip(reason="cần Windows")
    for item in items:
        if "windows" in item.keywords:
            item.add_marker(skip_windows)
