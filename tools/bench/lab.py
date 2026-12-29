"""A throw-away server (real HTTPS) + enrolled agent process on this computer."""

from __future__ import annotations

import base64
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx
import uvicorn
from dnslib.server import DNSLogger, DNSServer

from app.core.config import Settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import Parent
from app.db.session import make_engine, make_session_factory
from server.scripts import gen_secrets, make_lab_ca, run_server
from sync.client import enroll, make_http
from sync.credentials import CredentialStore
from sync.tls import pinned_ssl_context
from tools.acceptance import ROOT
from tools.acceptance.auto import LocalUpstream
from winapi.fakes import FakeProtector

EMAIL = "do.luong@lab.example"


@dataclass
class Target:
    """What the measurements need, whether it is the lab or the installed service."""

    pid: int
    dns: tuple[str, int]
    upstream: tuple[str, int]
    data_dir: Path
    web: httpx.Client | None  # logged in as the parent
    child_id: int | None


def log_in(web: httpx.Client, email: str, password: str) -> None:
    r = web.post("/auth/login", data={"email": email, "password": password})
    if r.status_code != 200:
        raise SystemExit(f"Không đăng nhập được dashboard (HTTP {r.status_code}).")
    web.headers["X-CSRF-Token"] = r.json()["csrf_token"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _settings(folder: Path, tls: make_lab_ca.LabTLS) -> Settings:
    private_key, _ = gen_secrets.write_keypair(folder / "secrets")
    return Settings(
        _env_file=None,
        env="development",
        db_url=f"sqlite:///{(folder / 'server.db').as_posix()}",
        aes_key=base64.urlsafe_b64encode(os.urandom(32)).decode(),
        hmac_secret=base64.urlsafe_b64encode(os.urandom(32)).decode(),
        policy_signing_key_path=private_key,
        host="127.0.0.1",
        port=_free_port(),
        tls_cert_path=tls.server_cert,
        tls_key_path=tls.server_key,
    )


@contextmanager
def _server(settings: Settings) -> Iterator[None]:
    config = run_server.build_config(settings)
    config.log_level = "error"
    config.configure_logging()
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("server đo lường không khởi động được")
        time.sleep(0.05)
    try:
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)


@contextmanager
def _agent(data_dir: Path, upstream_port: int) -> Iterator[tuple[int, int]]:
    proc = subprocess.Popen(  # noqa: S603 — this repo's own module
        [sys.executable, "-m", "tools.bench.agent_proc", str(data_dir), str(upstream_port)],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        ready = proc.stdout.readline().split()
        if len(ready) != 3:
            raise RuntimeError("agent đo lường không khởi động được")
        yield int(ready[1]), int(ready[2])  # the venv launcher's pid is not the agent's
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


@contextmanager
def lab() -> Iterator[Target]:
    password = base64.urlsafe_b64encode(os.urandom(18)).decode()
    with tempfile.TemporaryDirectory(prefix="ogk-bench-", ignore_cleanup_errors=True) as tmp:
        folder = Path(tmp)
        tls = make_lab_ca.make(folder / "tls", ["localhost", "127.0.0.1"])
        settings = _settings(folder, tls)
        engine = make_engine(settings.db_url)
        Base.metadata.create_all(engine)
        with make_session_factory(engine)() as db:
            db.add(Parent(email=EMAIL, password_hash=hash_password(password), display_name="PH"))
            db.commit()
        quiet = DNSLogger(
            log="-request,-reply,-recv,-send,-truncated,-error,-data", logf=lambda _: None
        )
        upstream = DNSServer(LocalUpstream(), address="127.0.0.1", port=0, logger=quiet)
        upstream.start_thread()
        up_port = upstream.server.server_address[1]
        # Not "localhost": Windows tries ::1 first and loses 2 s before each new connection.
        base, ca = f"https://127.0.0.1:{settings.port}", tls.ca_cert.read_text(encoding="ascii")
        data_dir = folder / "agent"
        data_dir.mkdir()
        try:
            with (
                _server(settings),
                httpx.Client(
                    base_url=base, verify=pinned_ssl_context(ca, tls.ca_pin), trust_env=False
                ) as web,
            ):
                log_in(web, EMAIL, password)
                r = web.post("/parent/children", json={"nickname": "Lab", "age_band": "6-11"})
                child_id = r.raise_for_status().json()["id"]
                policy = web.get(f"/parent/children/{child_id}/policy").json()["body"]
                policy["schedule"] = ["1" * 48] * 7
                policy["categories_blocked"] = ["social", "games", "age_inappropriate"]
                policy["domains"]["block"] = ["ogk-test.example"]
                # A hash rule makes the agent hash every running program: the costly case.
                policy["apps"]["block"] = [{"name": "ogk-bench.exe", "sha256": "0" * 64}]
                web.post(f"/parent/children/{child_id}/policy", json=policy).raise_for_status()
                code = web.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
                with make_http(base, ca, tls.ca_pin) as http:
                    creds, _ = enroll(base, code, ca, tls.ca_pin, os.urandom(32).hex(), http)
                CredentialStore(data_dir, FakeProtector(), None).save(creds)
                with _agent(data_dir, up_port) as (pid, dns_port):
                    yield Target(
                        pid,
                        ("127.0.0.1", dns_port),
                        ("127.0.0.1", up_port),
                        data_dir,
                        web,
                        child_id,
                    )
        finally:
            upstream.stop()
            upstream.server.server_close()
            engine.dispose()
