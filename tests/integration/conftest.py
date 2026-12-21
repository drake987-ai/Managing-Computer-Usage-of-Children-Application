"""Fixtures for API integration tests: a fresh SQLite DB and an HTTPS TestClient."""

from __future__ import annotations

import base64
import os
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.ratelimit import login_limiter, sensitive_limiter
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import Parent
from app.db.session import make_engine, make_session_factory
from app.main import create_app
from server.scripts import gen_secrets, make_lab_ca, run_server

PARENT_PASSWORD = "lab-only-pass-123"


@pytest.fixture
def api_settings(tmp_path: Path) -> Settings:
    private_key, _ = gen_secrets.write_keypair(tmp_path / "secrets")
    return Settings(
        _env_file=None,
        env="development",
        db_url=f"sqlite:///{(tmp_path / 'api.db').as_posix()}",
        aes_key=base64.urlsafe_b64encode(os.urandom(32)).decode(),
        hmac_secret=base64.urlsafe_b64encode(os.urandom(32)).decode(),
        policy_signing_key_path=private_key,
    )


@pytest.fixture
def api_engine(api_settings: Settings) -> Iterator[Engine]:
    engine = make_engine(api_settings.db_url)
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def db(api_engine: Engine) -> Iterator[Session]:
    with make_session_factory(api_engine)() as s:
        yield s


@pytest.fixture
def make_parent(db: Session) -> Callable[[str], Parent]:
    def _make(email: str) -> Parent:
        parent = Parent(
            email=email, password_hash=hash_password(PARENT_PASSWORD), display_name="PH"
        )
        db.add(parent)
        db.commit()
        return parent

    return _make


@pytest.fixture
def client(api_settings: Settings, api_engine: Engine) -> Iterator[TestClient]:
    """HTTPS base URL: session cookies are Secure and would not be sent over http."""
    login_limiter.reset()
    sensitive_limiter.reset()
    with TestClient(create_app(api_settings), base_url="https://testserver") as c:
        yield c
    login_limiter.reset()
    sensitive_limiter.reset()


def login(client: TestClient, email: str, password: str = PARENT_PASSWORD) -> str:
    """Log in; return the CSRF token (the session cookie stays in the client jar)."""
    r = client.post("/auth/login", data={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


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
