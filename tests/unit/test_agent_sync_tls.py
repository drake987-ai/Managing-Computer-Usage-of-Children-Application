"""Agent TLS pinning, machine fingerprint and credential storage (F5-3, P-1, F5-7)."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
from pathlib import Path

import pytest

from app.core import tls as server_tls
from sync.client import check_server_url
from sync.credentials import Credentials, CredentialsError, CredentialStore
from sync.tls import PinMismatchError, check_ca_pin, pinned_ssl_context, spki_pin
from winapi.acl import SID_ADMINISTRATORS, SID_SYSTEM, SID_USERS, icacls_file_args
from winapi.fakes import FakeFolderAcl, FakeProtector
from winapi.machine import fingerprint


@pytest.fixture(scope="module")
def ca_pem() -> str:
    return server_tls.make_lab_ca().cert_pem().decode("ascii")


def _creds(**over: object) -> Credentials:
    base = {
        "server_url": "https://10.0.0.5:8443",
        "device_id": "6f1c2b9e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
        "child_id": 1,
        "ca_pem": "-----BEGIN CERTIFICATE-----\n…",
        "ca_pin": "pin",
        "policy_verify_key": "a2V5",
        "access_token": "v1.ACCESS-SECRET.mac",
        "refresh_token": "REFRESH-SECRET",
    }
    return Credentials(**(base | over))  # type: ignore[arg-type]


# -- pinning -------------------------------------------------------------------------------


def test_agent_pin_matches_server_pin(ca_pem: str) -> None:
    """F5-3: agent tính pin SPKI giống hệt make_lab_ca.py in ra (base64 SHA-256 SPKI)."""
    cert = server_tls.load_certificate(ca_pem.encode())
    assert spki_pin(ca_pem) == server_tls.spki_pin(cert)


def test_wrong_pin_refused_before_network(ca_pem: str) -> None:
    """F5-3: file CA không khớp pin → từ chối ngay, không tạo kết nối."""
    other_pin = spki_pin(server_tls.make_lab_ca().cert_pem())
    with pytest.raises(PinMismatchError):
        check_ca_pin(ca_pem, other_pin)
    with pytest.raises(PinMismatchError):
        pinned_ssl_context(ca_pem, other_pin)
    with pytest.raises(PinMismatchError):
        check_ca_pin("not a certificate", other_pin)


def test_pinned_context_trusts_only_lab_ca(ca_pem: str) -> None:
    """F5-3: context chỉ tin đúng CA lab (không nạp kho CA hệ thống), TLS ≥ 1.2, kiểm hostname."""
    ctx = pinned_ssl_context(ca_pem, spki_pin(ca_pem))
    assert len(ctx.get_ca_certs()) == 1
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


@pytest.mark.parametrize(
    "url",
    ["http://10.0.0.5:8443", "https://", "https://h/api", "https://u:p@h", "https://h/?x=1", "h"],
)
def test_server_url_must_be_plain_https(url: str) -> None:
    """F5-3: chỉ chấp nhận https://máy-chủ[:cổng] — không HTTP trần."""
    with pytest.raises(ValueError):
        check_server_url(url)


def test_server_url_normalised() -> None:
    """F5-3: địa chỉ server được chuẩn hóa và giữ https."""
    assert check_server_url(" https://10.0.0.5:8443/ ") == "https://10.0.0.5:8443"


# -- fingerprint ---------------------------------------------------------------------------


def test_fingerprint_is_salted_hash_of_machine_guid() -> None:
    """P-1/NT2: chỉ gửi băm có muối của MachineGuid, không gửi định danh gốc."""
    guid = "1B4F7A3C-0D2E-4F5A-9B8C-7D6E5F4A3B2C"
    fp = fingerprint(guid)
    assert len(fp) == 64 and all(c in "0123456789abcdef" for c in fp)
    assert fp == fingerprint(guid.lower())
    assert fp != hashlib.sha256(guid.encode()).hexdigest()
    assert guid.lower() not in fp


@pytest.mark.windows
def test_machine_guid_readable_without_admin() -> None:
    """P-1: đọc MachineGuid trên Windows thật (không cần admin)."""
    from winapi.machine import machine_guid

    assert len(machine_guid()) >= 32


# -- credentials ---------------------------------------------------------------------------


def test_credentials_roundtrip_tokens_never_plaintext(tmp_path: Path) -> None:
    """F5-5: token lưu đã bảo vệ (DPAPI) — file không chứa token dạng rõ."""
    store = CredentialStore(tmp_path, FakeProtector())
    creds = _creds()
    store.save(creds)
    raw = store.path.read_text(encoding="utf-8")
    assert "ACCESS-SECRET" not in raw and "REFRESH-SECRET" not in raw
    assert json.loads(raw)["device_id"] == creds.device_id
    assert store.load() == creds


def test_credentials_repr_hides_tokens() -> None:
    """F5-5: log/traceback không lộ token."""
    assert "SECRET" not in repr(_creds())


def test_credentials_file_restricted_in_production(tmp_path: Path) -> None:
    """F5-7: credentials.json chỉ SYSTEM/Administrators đọc được (trẻ không đọc được)."""
    acl = FakeFolderAcl()
    store = CredentialStore(tmp_path, FakeProtector(), acl)
    store.save(_creds())
    assert len(acl.restricted_files) == 1
    assert store.path.exists() and not store.path.with_suffix(".tmp").exists()


def test_icacls_file_args_exclude_users() -> None:
    """F5-7: file bí mật bỏ kế thừa, không cấp quyền nào cho Users."""
    args = icacls_file_args(Path(r"C:\ProgramData\OpenGuardKids\credentials.json"))
    assert "/inheritance:r" in args
    assert f"*{SID_SYSTEM}:F" in args and f"*{SID_ADMINISTRATORS}:F" in args
    assert not any(SID_USERS in a for a in args)


def test_credentials_from_other_machine_rejected(tmp_path: Path) -> None:
    """F5-5: blob không giải được (chép từ máy khác) → lỗi rõ ràng, không crash."""
    store = CredentialStore(tmp_path, FakeProtector())
    store.save(_creds())
    doc = json.loads(store.path.read_text(encoding="utf-8"))
    doc["refresh_token"] = "QUJD"  # base64 "ABC": not a protected blob
    store.path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(CredentialsError):
        store.load()


def test_missing_credentials_means_not_enrolled(tmp_path: Path) -> None:
    """P-1: chưa có thông tin thiết bị → báo cần ghép đôi."""
    with pytest.raises(CredentialsError, match="ghép đôi"):
        CredentialStore(tmp_path, FakeProtector()).load()


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="DPAPI")
def test_real_dpapi_roundtrip() -> None:
    """F5-5: DPAPI thật (phạm vi máy) mã hóa/giải mã được, bản mã khác bản rõ."""
    from winapi.dpapi import DpapiProtector

    p = DpapiProtector()
    blob = p.protect(b"refresh-token-value")
    assert b"refresh-token-value" not in blob
    assert p.unprotect(blob) == b"refresh-token-value"
