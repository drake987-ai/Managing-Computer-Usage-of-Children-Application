"""Create the lab TLS material for OGK-Server (F5-3) and print the SPKI pins.

Writes into ``.secrets/tls/`` (git-ignored, like every ``*.pem``):
  * ``ca.pem`` / ``ca_key.pem``         — self-signed lab CA (EC P-256, 5 years);
  * ``server.pem`` / ``server_key.pem`` — server certificate (leaf + CA chain) for the
    names/IPs given with ``--host`` (default: localhost, 127.0.0.1), 397 days.

Prints the SPKI SHA-256 pins (base64) the agent stores at enrollment. Pin the **CA** pin
to survive re-issuing the server certificate; the server pin is printed too.

An existing CA is reused unless ``--force``, so the CA pin stays the same when only the
server certificate is re-issued (e.g. the VM got a new IP). ``--update-env`` writes
``OGK_TLS_CERT_PATH`` / ``OGK_TLS_KEY_PATH`` into ``.env``.

Usage: ``python server/scripts/make_lab_ca.py [--host 192.168.56.10 ...] [--update-env]``
Lab only — never use this CA for anything else.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:  # allow `python server/scripts/make_lab_ca.py`
    sys.path.insert(0, str(SERVER_DIR))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from app.core.tls import (  # noqa: E402
    Issued,
    issue_server_cert,
    load_certificate,
    make_lab_ca,
    spki_pin,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = REPO_ROOT / ".secrets" / "tls"
DEFAULT_HOSTS = ["localhost", "127.0.0.1"]
CA_CERT, CA_KEY = "ca.pem", "ca_key.pem"
SERVER_CERT, SERVER_KEY = "server.pem", "server_key.pem"


@dataclass(frozen=True)
class LabTLS:
    ca_cert: Path
    server_cert: Path
    server_key: Path
    ca_pin: str
    server_pin: str
    reused_ca: bool


def _write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    if os.name != "nt":
        path.chmod(0o600)


def _load_ca(out: Path) -> Issued | None:
    cert_path, key_path = out / CA_CERT, out / CA_KEY
    if not (cert_path.exists() and key_path.exists()):
        return None
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError(f"{key_path} không phải khóa EC")
    return Issued(load_certificate(cert_path), key)


def make(out: Path, hosts: list[str], force: bool = False) -> LabTLS:
    out.mkdir(parents=True, exist_ok=True)
    ca = None if force else _load_ca(out)
    reused = ca is not None
    if ca is None:
        ca = make_lab_ca()
        (out / CA_CERT).write_bytes(ca.cert_pem())
        _write_private(out / CA_KEY, ca.key_pem())
    server = issue_server_cert(ca, hosts)
    (out / SERVER_CERT).write_bytes(server.cert_pem() + ca.cert_pem())  # leaf first
    _write_private(out / SERVER_KEY, server.key_pem())
    return LabTLS(
        ca_cert=out / CA_CERT,
        server_cert=out / SERVER_CERT,
        server_key=out / SERVER_KEY,
        ca_pin=spki_pin(ca.cert),
        server_pin=spki_pin(server.cert),
        reused_ca=reused,
    )


def update_env(env_path: Path, cert: Path, key: Path) -> None:
    """Set the two TLS paths in ``.env``, keeping every other line as it is."""
    wanted = {"OGK_TLS_CERT_PATH": cert.as_posix(), "OGK_TLS_KEY_PATH": key.as_posix()}
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    seen: set[str] = set()
    for i, line in enumerate(lines):
        name = line.split("=", 1)[0].strip()
        if name in wanted:
            lines[i] = f"{name}={wanted[name]}"
            seen.add(name)
    lines += [f"{n}={v}" for n, v in wanted.items() if n not in seen]
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="thư mục ghi chứng chỉ")
    parser.add_argument(
        "--host", action="append", help="tên máy/IP của server (lặp lại được); mặc định localhost"
    )
    parser.add_argument("--force", action="store_true", help="tạo lại cả CA (pin CA sẽ đổi)")
    parser.add_argument("--update-env", action="store_true", help="ghi đường dẫn vào .env")
    parser.add_argument("--env-file", type=Path, default=REPO_ROOT / ".env")
    args = parser.parse_args(argv)

    result = make(args.out, args.host or DEFAULT_HOSTS, force=args.force)
    print(("Dùng lại CA có sẵn: " if result.reused_ca else "Đã tạo CA mới: ") + str(result.ca_cert))
    print(f"Chứng chỉ server: {result.server_cert} (khóa: {result.server_key})")
    print(f"Tên/IP hợp lệ: {', '.join(args.host or DEFAULT_HOSTS)}")
    print(f"SPKI pin CA     (sha256/base64): {result.ca_pin}")
    print(f"SPKI pin server (sha256/base64): {result.server_pin}")
    if args.update_env:
        update_env(args.env_file, result.server_cert, result.server_key)
        print(f"Đã ghi OGK_TLS_CERT_PATH / OGK_TLS_KEY_PATH vào {args.env_file}")
    else:
        print("Đặt OGK_TLS_CERT_PATH và OGK_TLS_KEY_PATH trong .env (hoặc chạy với --update-env).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
