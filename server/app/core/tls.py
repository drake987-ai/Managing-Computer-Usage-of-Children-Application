"""TLS for the lab server (F5-3): self-signed lab CA, TLS 1.2+ only, SPKI pins.

* ``server_ssl_context`` — the context uvicorn serves with: TLS 1.2 minimum, no
  compression, no renegotiation, forward-secret AEAD ciphers only for TLS 1.2.
* ``spki_pin`` — base64(SHA-256(SubjectPublicKeyInfo DER)) of a certificate: what the
  agent pins (PROTOCOL "Quy ước chung"). Pinning the key, not the whole certificate,
  survives re-issuing a certificate for the same key.
* ``make_lab_ca`` / ``issue_server_cert`` — used by ``server/scripts/make_lab_ca.py``.
  Lab only: the CA key stays on the server machine, never in git (``*.pem`` ignored).
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MIN_TLS_VERSION = ssl.TLSVersion.TLSv1_2
# TLS 1.2 suites: ECDHE (forward secrecy) + AEAD only. TLS 1.3 suites are fixed by OpenSSL.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"
CA_VALID_DAYS = 5 * 365
SERVER_VALID_DAYS = 397  # browser limit for leaf certificates


def server_ssl_context(cert_path: str | Path, key_path: str | Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = MIN_TLS_VERSION
    ctx.set_ciphers(TLS12_CIPHERS)
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


def load_certificate(pem: bytes | str | Path) -> x509.Certificate:
    """First certificate of a PEM file / PEM bytes (a chain file starts with the leaf)."""
    data = Path(pem).read_bytes() if isinstance(pem, str | Path) else pem
    return x509.load_pem_x509_certificate(data)


def spki_pin(cert: x509.Certificate) -> str:
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


def spki_pin_from_der(der_cert: bytes) -> str:
    """Pin of a peer certificate as returned by ``SSLSocket.getpeercert(binary_form=True)``."""
    return spki_pin(x509.load_der_x509_certificate(der_cert))


@dataclass(frozen=True)
class Issued:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    def cert_pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def key_pem(self) -> bytes:
        return self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )


def _name(common_name: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def make_lab_ca(now: datetime | None = None) -> Issued:
    now = now or datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = _name("OpenGuard Kids Lab CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=CA_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return Issued(cert, key)


def _san(hosts: Iterable[str]) -> x509.SubjectAlternativeName:
    names: list[x509.GeneralName] = []
    for host in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    return x509.SubjectAlternativeName(names)


def issue_server_cert(ca: Issued, hosts: list[str], now: datetime | None = None) -> Issued:
    """Leaf certificate for the server, valid for every name/IP in ``hosts`` (SAN)."""
    if not hosts:
        raise ValueError("cần ít nhất một tên máy hoặc IP")
    now = now or datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(hosts[0]))
        .issuer_name(ca.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=SERVER_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_san(hosts), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()),
            critical=False,
        )
        .sign(ca.key, hashes.SHA256())
    )
    return Issued(cert, key)
