"""Agent WebSocket client against the real TLS server (uvicorn): delivery, ack, latency (F4-2)."""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agent_v1 import enroll_limiter, refresh_limiter
from app.db.models import Command, Parent
from server.scripts import make_lab_ca
from sync.client import AgentClient, enroll, make_http
from sync.tls import pinned_ssl_context
from sync.ws import CommandSocket
from tests.integration.conftest import PARENT_PASSWORD, login
from winapi.machine import fingerprint

EMAIL = "nha.ws@lab.example"
GUID = "7E3F9A2B-1C4D-4E5F-8A9B-0C1D2E3F4A5B"


@pytest.fixture(autouse=True)
def _reset_limiters() -> None:
    enroll_limiter.reset()
    refresh_limiter.reset()


@pytest.fixture
def family(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int]:
    make_parent(EMAIL)
    client.headers["X-CSRF-Token"] = login(client, EMAIL)
    r = client.post("/parent/children", json={"nickname": "Ti", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    return client, r.json()["id"]


Running = tuple[CommandSocket, "queue.Queue[dict[str, Any]]", str, str, threading.Thread]


@pytest.fixture
def running(
    tls_server: tuple[int, make_lab_ca.LabTLS], family: tuple[TestClient, int]
) -> Iterator[Running]:
    """Enrolled agent + its WS client (thread not started yet)."""
    port, tls = tls_server
    parent, child_id = family
    base = f"https://localhost:{port}"
    ca = tls.ca_cert.read_text(encoding="ascii")
    code = parent.post(f"/parent/children/{child_id}/enroll-code").json()["code"]
    http = make_http(base, ca, tls.ca_pin)
    creds, info = enroll(base, code, ca, tls.ca_pin, fingerprint(GUID), http)
    api = AgentClient(creds, None, http, access_expires_in=info.access_expires_in)
    received: queue.Queue[dict[str, Any]] = queue.Queue()
    sock = CommandSocket(api, received.put)
    stop = threading.Event()
    thread = threading.Thread(target=sock.run, args=(stop,), daemon=True)
    yield sock, received, base, ca, thread
    stop.set()
    thread.join(timeout=5)
    http.close()


def test_pending_command_delivered_over_wss_and_acked(
    running: Running, family: tuple[TestClient, int], db: Session
) -> None:
    """P-3: lệnh tạo khi agent chưa nối được gửi ngay sau auth_ok qua wss (TLS pin), rồi ack."""
    sock, received, _, _, thread = running
    parent, child_id = family
    r = parent.post(
        f"/parent/children/{child_id}/commands", json={"type": "add_minutes", "minutes": 30}
    )
    assert r.status_code == 201, r.text
    thread.start()
    command = received.get(timeout=10)
    assert command["type"] == "add_minutes" and command["args"]["minutes"] == 30
    assert command["args"]["set_by"]  # NT4: who sent it
    deadline = time.monotonic() + 5
    while True:
        db.expire_all()
        row = db.scalars(select(Command).where(Command.id == command["id"])).one()
        if row.acked_at is not None or time.monotonic() > deadline:
            break
        time.sleep(0.05)
    assert row.acked_at is not None
    assert sock.connected.is_set()


def test_dashboard_click_reaches_agent_in_under_5_seconds(running: Running) -> None:
    """F4-2: phụ huynh bấm "Khóa ngay" trên dashboard → agent nhận qua WS trong < 5 giây."""
    sock, received, base, ca, thread = running
    thread.start()
    assert sock.connected.wait(10)
    ctx = pinned_ssl_context(ca, sock.api.credentials.ca_pin)
    with httpx.Client(base_url=base, verify=ctx, trust_env=False) as web:
        r = web.post("/auth/login", data={"email": EMAIL, "password": PARENT_PASSWORD})
        assert r.status_code == 200, r.text
        csrf = r.json()["csrf_token"]
        child_id = web.get("/parent/children").json()["items"][0]["id"]
        clicked = time.monotonic()
        r = web.post(
            f"/parent/children/{child_id}/commands",
            json={"type": "lock_now", "reason": "Đến giờ ăn cơm"},
            headers={"X-CSRF-Token": csrf},
        )
        assert r.status_code == 201, r.text
    command = received.get(timeout=5)
    latency = time.monotonic() - clicked
    assert command["type"] == "lock_now" and command["args"]["reason"] == "Đến giờ ăn cơm"
    assert latency < 5.0
