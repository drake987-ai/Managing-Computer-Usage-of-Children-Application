"""F3-1/NT2: events keep only the registrable domain ("tên miền cấp hai")."""

from __future__ import annotations

import pytest

from app.core.domains import normalize_host, registrable_domain


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.test", "example.test"),
        ("www.hoc.example.test", "example.test"),
        ("vi.wikipedia.org", "wikipedia.org"),
        ("hoc.truong.edu.vn", "truong.edu.vn"),
        ("tin.bao.com.vn", "bao.com.vn"),
        ("a.b.example.co.uk", "example.co.uk"),
        ("example-blocked.test", "example-blocked.test"),
    ],
)
def test_registrable_domain(host: str, expected: str) -> None:
    """F3-1: rút gọn tên miền đầy đủ về tên miền cấp hai (gồm hậu tố .edu.vn, .com.vn)."""
    assert registrable_domain(host) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("WWW.Example.TEST.", "www.example.test"),
        ("https://example.test", None),
        ("example.test/path", None),
        ("example.test:443", None),
        ("localhost", None),
        ("-bad-.test", None),
        ("", None),
    ],
)
def test_normalize_host(raw: str, expected: str | None) -> None:
    """NT2: chỉ nhận tên miền thuần, từ chối URL/cổng/đường dẫn."""
    assert normalize_host(raw) == expected
