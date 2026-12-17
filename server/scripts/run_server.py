"""Run OGK-Server over HTTPS with TLS 1.2+ only (F5-3).

Reads ``.env`` / ``OGK_*`` (host, port, ``OGK_TLS_CERT_PATH``, ``OGK_TLS_KEY_PATH``).
Refuses to start without a certificate: the dashboard cookies are ``Secure`` and the
agent pins the server key, so plain HTTP is never a valid mode. Create the lab
certificates first with ``server/scripts/make_lab_ca.py --update-env``.

``X-Forwarded-For`` is ignored (``proxy_headers=False``): there is no trusted proxy in the
lab, so the audit IP (F4-4) and rate limits use the real peer address.

Usage: ``python server/scripts/run_server.py`` (or ``server/scripts/run_server.ps1``).
"""

from __future__ import annotations

import sys
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:  # allow `python server/scripts/run_server.py`
    sys.path.insert(0, str(SERVER_DIR))

import uvicorn  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.tls import server_ssl_context  # noqa: E402
from app.main import create_app  # noqa: E402


class TLSConfigError(RuntimeError):
    pass


def tls_paths(settings: Settings) -> tuple[Path, Path]:
    cert, key = settings.tls_cert_path, settings.tls_key_path
    if cert is None or key is None:
        raise TLSConfigError(
            "Chưa cấu hình OGK_TLS_CERT_PATH / OGK_TLS_KEY_PATH — "
            "chạy server/scripts/make_lab_ca.py --update-env trước."
        )
    for path in (cert, key):
        if not path.is_file():
            raise TLSConfigError(f"Không tìm thấy file TLS: {path}")
    return cert, key


def build_config(settings: Settings) -> uvicorn.Config:
    cert, key = tls_paths(settings)
    server_ssl_context(cert, key)  # fail fast on a bad cert/key pair
    return uvicorn.Config(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        ssl_context_factory=lambda _config, _default: server_ssl_context(cert, key),
        proxy_headers=False,
        server_header=False,
        log_level="info",
    )


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    try:
        config = build_config(get_settings())
    except TLSConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"OGK-Server: https://{config.host}:{config.port} (TLS ≥ 1.2)")
    uvicorn.Server(config).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
