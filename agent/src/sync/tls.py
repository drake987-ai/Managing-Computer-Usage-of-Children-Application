"""Certificate pinning for agent → server connections (F5-3, D-020).

The operator runs `server/scripts/make_lab_ca.py`, which prints the SPKI pin of the lab CA, and
copies the CA certificate (public, `ca.pem`) to the child's machine for enrollment. The agent:

1. checks `base64(sha256(SPKI DER))` of that CA equals the pin typed by the operator — a swapped
   or wrong file is refused before any network traffic;
2. builds an SSL context that trusts **only** that CA (the Windows/system store is not loaded),
   with hostname checking and TLS 1.2 minimum.

A server whose certificate does not chain to the pinned CA (another CA, self-signed MITM proxy,
a public CA) fails the handshake, so no request or token is ever sent to it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class PinMismatchError(ValueError):
    """The CA certificate does not match the pinned SPKI hash."""


def spki_pin(cert_pem: bytes | str) -> str:
    data = cert_pem.encode("utf-8") if isinstance(cert_pem, str) else cert_pem
    cert = x509.load_pem_x509_certificate(data)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


def check_ca_pin(ca_pem: bytes | str, expected_pin: str) -> None:
    try:
        actual = spki_pin(ca_pem)
    except ValueError as exc:
        raise PinMismatchError(f"không đọc được chứng chỉ CA: {exc}") from exc
    if not hmac.compare_digest(actual, expected_pin.strip()):
        raise PinMismatchError("chứng chỉ CA không khớp mã pin (SPKI SHA-256)")


def pinned_ssl_context(ca_pem: bytes | str, expected_pin: str) -> ssl.SSLContext:
    check_ca_pin(ca_pem, expected_pin)
    pem = ca_pem.decode("ascii") if isinstance(ca_pem, bytes) else ca_pem
    # cadata given → only this CA is trusted; default/system certificates are NOT loaded.
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=pem)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
