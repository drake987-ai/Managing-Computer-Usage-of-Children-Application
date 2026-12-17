"""F5-3: the real uvicorn server speaks TLS 1.2+ only and presents the pinned key."""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import uvicorn

from app.core.config import Settings
from app.core.tls import spki_pin_from_der
from server.scripts import make_lab_ca, run_server


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def tls_server(api_settings: Settings, tmp_path: Path) -> Iterator[tuple[int, make_lab_ca.LabTLS]]:
    tls = make_lab_ca.make(tmp_path / "tls", ["localhost", "127.0.0.1"])
    settings = api_settings.model_copy(
        update={
            "host": "127.0.0.1",
            "port": _free_port(),
            "tls_cert_path": tls.server_cert,
            "tls_key_path": tls.server_key,
        }
    )
    config = run_server.build_config(settings)
    config.log_level = "warning"
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "server did not start"
        time.sleep(0.05)
    yield settings.port, tls
    server.should_exit = True
    thread.join(timeout=10)


def _client_ctx(ca: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def test_https_works_and_presents_pinned_key(tls_server: tuple[int, make_lab_ca.LabTLS]) -> None:
    """F5-3: client tin CA lab kết nối được; khóa server khớp pin in ra; TLS ≥ 1.2."""
    port, tls = tls_server
    conn = http.client.HTTPSConnection("localhost", port, context=_client_ctx(tls.ca_cert))
    conn.request("GET", "/healthz")
    resp = conn.getresponse()
    assert resp.status == 200
    assert resp.getheader("server") is None  # no version banner
    sock = conn.sock
    assert isinstance(sock, ssl.SSLSocket)
    assert sock.version() in {"TLSv1.2", "TLSv1.3"}
    der = sock.getpeercert(binary_form=True)
    assert der is not None and spki_pin_from_der(der) == tls.server_pin
    conn.close()


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1_1 is deprecated:DeprecationWarning")
def test_old_tls_versions_are_refused(tls_server: tuple[int, make_lab_ca.LabTLS]) -> None:
    """F5-3: client chỉ nói TLS 1.1 → bắt tay thất bại."""
    port, tls = tls_server
    ctx = _client_ctx(tls.ca_cert)
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
        pytest.raises((ssl.SSLError, ConnectionError)),
        ctx.wrap_socket(raw, server_hostname="localhost"),
    ):
        pass


def test_untrusted_server_is_rejected(
    tls_server: tuple[int, make_lab_ca.LabTLS], tmp_path: Path
) -> None:
    """F5-3: client tin một CA khác → từ chối chứng chỉ server."""
    port, _ = tls_server
    other = make_lab_ca.make(tmp_path / "other", ["localhost"])
    client = _client_ctx(other.ca_cert)
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
        pytest.raises(ssl.SSLCertVerificationError),
        client.wrap_socket(raw, server_hostname="localhost"),
    ):
        pass


def test_run_server_refuses_to_start_without_tls(api_settings: Settings) -> None:
    """F5-3: thiếu OGK_TLS_CERT_PATH/KEY_PATH hoặc file không tồn tại → không chạy HTTP trần."""
    with pytest.raises(run_server.TLSConfigError):
        run_server.build_config(api_settings)
    missing = api_settings.model_copy(
        update={"tls_cert_path": Path("nope.pem"), "tls_key_path": Path("nope_key.pem")}
    )
    with pytest.raises(run_server.TLSConfigError):
        run_server.build_config(missing)
