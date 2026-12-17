"""F5-3: lab CA, server certificate, SPKI pins and the TLS 1.2+ server context."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.core.tls import (
    MIN_TLS_VERSION,
    issue_server_cert,
    load_certificate,
    make_lab_ca,
    server_ssl_context,
    spki_pin,
    spki_pin_from_der,
)
from server.scripts import make_lab_ca as script


def test_server_cert_is_issued_by_lab_ca_for_given_hosts() -> None:
    """F5-3: cert server do CA lab ký, hợp lệ cho tên/IP khai báo, chỉ dùng cho server."""
    ca = make_lab_ca()
    leaf = issue_server_cert(ca, ["ogk.lab.test", "192.168.56.10"])
    leaf.cert.verify_directly_issued_by(ca.cert)
    san = leaf.cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["ogk.lab.test"]
    assert san.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address("192.168.56.10")]
    assert ca.cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert not leaf.cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    with pytest.raises(ValueError):
        issue_server_cert(ca, [])


def test_spki_pin_is_sha256_of_public_key_info() -> None:
    """F5-3: pin = base64(SHA-256(SPKI DER)); như nhau khi tính từ PEM hay DER."""
    ca = make_lab_ca()
    spki = ca.cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    expected = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    assert spki_pin(ca.cert) == expected
    der = ca.cert.public_bytes(serialization.Encoding.DER)
    assert spki_pin_from_der(der) == expected


def test_server_context_refuses_below_tls12(tmp_path: Path) -> None:
    """F5-3: context của server đặt tối thiểu TLS 1.2."""
    tls = script.make(tmp_path, ["localhost"])
    ctx = server_ssl_context(tls.server_cert, tls.server_key)
    assert ctx.minimum_version == MIN_TLS_VERSION == ssl.TLSVersion.TLSv1_2
    assert ctx.options & ssl.OP_NO_COMPRESSION


def test_script_reuses_ca_so_ca_pin_stays(tmp_path: Path) -> None:
    """F5-3: cấp lại cert server giữ nguyên CA (pin CA không đổi); --force tạo CA mới."""
    first = script.make(tmp_path, ["localhost"])
    again = script.make(tmp_path, ["localhost", "10.0.0.5"])
    assert again.reused_ca and again.ca_pin == first.ca_pin
    assert again.server_pin != first.server_pin
    chain = again.server_cert.read_bytes()
    assert chain.count(b"BEGIN CERTIFICATE") == 2  # leaf + CA
    assert spki_pin(load_certificate(again.server_cert)) == again.server_pin
    forced = script.make(tmp_path, ["localhost"], force=True)
    assert not forced.reused_ca and forced.ca_pin != first.ca_pin


def test_update_env_sets_only_tls_paths(tmp_path: Path) -> None:
    """F5-3/F5-5: --update-env chỉ ghi 2 đường dẫn TLS, giữ nguyên các dòng khác."""
    env = tmp_path / ".env"
    env.write_text("OGK_ENV=development\nOGK_TLS_CERT_PATH=\nOGK_AES_KEY=abc\n", encoding="utf-8")
    script.update_env(env, tmp_path / "s.pem", tmp_path / "k.pem")
    lines = env.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "OGK_ENV=development" and lines[2] == "OGK_AES_KEY=abc"
    assert lines[1] == f"OGK_TLS_CERT_PATH={(tmp_path / 's.pem').as_posix()}"
    assert lines[3] == f"OGK_TLS_KEY_PATH={(tmp_path / 'k.pem').as_posix()}"
