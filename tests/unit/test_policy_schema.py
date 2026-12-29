"""F4-3/F2-4/NT2/D-003: policy schema validation and Ed25519 signatures over canonical JSON."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from app.core.policy_schema import PolicyBody
from app.core.signing import canonical_json, public_key_b64, sign_document, verify_document
from app.services.policy import DEFAULT_POLICY_PATH, default_policy_body


def _raw() -> dict[str, Any]:
    return json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))


def test_default_policy_6_11_validates() -> None:
    """F2-4/D-002: policy mặc định 6–11 hợp lệ; hết hạn offline giữ policy đã ký, N=7."""
    body = default_policy_body()
    assert body.offline.max_days == 7 and body.offline.on_expire == "keep_last_signed"
    assert "age_inappropriate" in body.categories_blocked
    assert body.warnings_min == [10, 5, 1]


@pytest.mark.parametrize(
    "bad_domain",
    ["https://example.test/page", "example.test/path", "example.test:8080", "", "no_tld"],
)
def test_domains_must_be_host_names_not_urls(bad_domain: str) -> None:
    """NT2: luật tên miền chỉ chứa tên miền, không chứa URL/đường dẫn."""
    raw = _raw()
    raw["domains"]["block"] = [bad_domain]
    with pytest.raises(ValidationError):
        PolicyBody.model_validate(raw)


def test_domains_are_normalized() -> None:
    """F4-3: tên miền chuẩn hóa chữ thường, bỏ dấu chấm cuối, không trùng."""
    raw = _raw()
    raw["domains"]["block"] = ["Example-Blocked.TEST.", "example-blocked.test", "b.example"]
    body = PolicyBody.model_validate(raw)
    assert body.domains.block == ["b.example", "example-blocked.test"]


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("schedule",), ["1" * 48] * 6),  # 6 days
        (("schedule",), ["2" * 48] * 7),
        (("quota", "weekday_min"), 2000),
        (("categories_blocked",), ["adult"]),  # unknown category id
        (("offline", "on_expire"), "unlock_all"),  # fail-open is rejected (D-002)
        (("apps", "block"), [{"name": "C:\\Games\\game.exe"}]),  # path, not a file name
        (("apps", "block"), [{"reason": "không có name/sha256"}]),
        (("app_groups",), [{"id": "games"}, {"id": "games"}]),
        (("paused_until",), "2026-12-17T08:00:00"),  # no time zone
    ],
)
def test_invalid_bodies_are_rejected(path: tuple[str, ...], value: Any) -> None:
    """F4-3: policy sai cấu trúc bị từ chối trước khi ký."""
    raw = _raw()
    target = raw
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        PolicyBody.model_validate(raw)


def test_unknown_fields_are_rejected() -> None:
    """NT2: policy không thể mang thêm trường lạ (vd dữ liệu cá nhân)."""
    raw = _raw()
    raw["child_full_name"] = "x"
    with pytest.raises(ValidationError):
        PolicyBody.model_validate(raw)


def test_paused_until_is_utc_z_on_the_wire() -> None:
    """F4-6, M6: PROTOCOL: thời gian trên dây là ISO-8601 UTC với Z."""
    raw = _raw()
    raw["paused_until"] = "2026-12-17T15:00:00+07:00"
    wire = PolicyBody.model_validate(raw).to_wire()
    assert wire["paused_until"] == "2026-12-17T08:00:00Z"
    again = PolicyBody.model_validate(wire)
    assert again.paused_until == datetime(2026, 12, 17, 8, tzinfo=UTC)


def test_canonical_json_is_order_independent_and_unicode() -> None:
    """F4-3, D-003: canonical JSON không phụ thuộc thứ tự khóa, giữ nguyên tiếng Việt."""
    a = canonical_json({"b": 1, "a": "Mẹ Lan"})
    b = canonical_json({"a": "Mẹ Lan", "b": 1})
    assert a == b == '{"a":"Mẹ Lan","b":1}'.encode()


def test_signature_detects_any_change_and_wrong_key() -> None:
    """F4-3/D-003: sửa bất kỳ trường nào, hoặc dùng khóa khác → chữ ký sai."""
    key = Ed25519PrivateKey.generate()
    public = public_key_b64(key)
    doc: dict[str, Any] = {
        "policy_id": 1,
        "version": 2,
        "child_id": 3,
        "issued_at": "2026-12-17T08:00:00Z",
        "set_by": "Mẹ Lan",
        "body": default_policy_body().to_wire(),
    }
    signed = {**doc, "sig": sign_document(key, doc)}
    assert verify_document(public, signed)

    for field, value in (("version", 3), ("child_id", 4), ("set_by", "Bin")):
        assert not verify_document(public, {**signed, field: value})
    tampered = json.loads(json.dumps(signed))
    tampered["body"]["quota"]["weekday_min"] = 600
    assert not verify_document(public, tampered)

    other = public_key_b64(Ed25519PrivateKey.generate())
    assert not verify_document(other, signed)
    assert not verify_document(public, {**signed, "sig": "not base64!"})
    assert not verify_document(public, {k: v for k, v in signed.items() if k != "sig"})
    assert not verify_document(base64.b64encode(b"short").decode(), signed)
    with pytest.raises(ValueError):
        sign_document(key, signed)


def test_domain_keywords_validation() -> None:
    """NT2: từ khóa chỉ khớp hostname (3–32 ký tự chữ/số/gạch), từ chối URL/khoảng trắng."""
    raw = _raw()
    raw["domains"]["keywords"] = ["Casino", "bet", "bet"]
    body = PolicyBody.model_validate(raw)
    assert body.domains.keywords == ["bet", "casino"]

    for bad in ("ab", "https://bad", "has space", "a/b"):
        raw["domains"]["keywords"] = [bad]
        with pytest.raises(ValidationError):
            PolicyBody.model_validate(raw)
