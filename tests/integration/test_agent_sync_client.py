"""Agent sync client against the real server app: enroll, auto refresh, pinning (P-1, F5-3)."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.agent_v1 import enroll_limiter, refresh_limiter
from app.db.models import Parent
from engine.policy_model import PolicyRejected
from server.scripts import make_lab_ca
from service.__main__ import build_parser, cmd_enroll
from storage import AgentStore
from sync.client import (
    AgentClient,
    DeviceRevokedError,
    ReenrollRequiredError,
    enroll,
    make_http,
)
from sync.credentials import CredentialStore
from sync.policy import PolicyKeeper
from sync.tls import PinMismatchError, spki_pin
from tests.integration.conftest import login
from winapi.fakes import FakeFolderAcl, FakeProtector
from winapi.machine import fingerprint

EMAIL = "nha.sync@lab.example"
GUID = "1B4F7A3C-0D2E-4F5A-9B8C-7D6E5F4A3B2C"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def _reset_limiters() -> None:
    enroll_limiter.reset()
    refresh_limiter.reset()


@pytest.fixture
def family(make_parent: Callable[[str], Parent], client: TestClient) -> tuple[TestClient, int]:
    make_parent(EMAIL)
    client.headers["X-CSRF-Token"] = login(client, EMAIL)
    r = client.post("/parent/children", json={"nickname": "Bin", "age_band": "6-11"})
    assert r.status_code == 201, r.text
    return client, r.json()["id"]


@pytest.fixture
def agent_http(client: TestClient) -> Iterator[TestClient]:
    """Separate cookie-less client for the agent, same app (no parent session leaks in)."""
    c = TestClient(client.app, base_url="https://testserver")
    yield c
    c.close()


def _code(parent: TestClient, child_id: int) -> str:
    r = parent.post(f"/parent/children/{child_id}/enroll-code")
    assert r.status_code == 201, r.text
    return r.json()["code"]


def _heartbeat(api: AgentClient) -> dict:
    return api.request(
        "POST",
        "/api/v1/heartbeat",
        json={
            "policy_version": 0,
            "state": "active",
            "quota_used_sec": {"daily": 0, "groups": {}},
            "client_wall_time": 1765700000.0,
            "mono_elapsed": 1.0,
            "clock_tamper": {"detected": False, "delta_sec": 0},
        },
    )


@pytest.fixture
def enrolled(
    family: tuple[TestClient, int], agent_http: TestClient, tmp_path: Path
) -> tuple[AgentClient, CredentialStore, FakeClock]:
    parent, child_id = family
    creds, info = enroll(
        "https://testserver", _code(parent, child_id), "ca", "pin", fingerprint(GUID), agent_http
    )
    assert creds.child_id == child_id and info.policy_version == 1
    assert creds.policy_verify_key  # Ed25519 key delivered over the pinned channel
    store = CredentialStore(tmp_path, FakeProtector())
    store.save(creds)
    clock = FakeClock()
    api = AgentClient(creds, store, agent_http, clock, info.access_expires_in)
    return api, store, clock


Enrolled = tuple[AgentClient, CredentialStore, FakeClock]


def test_enroll_then_authenticated_call(enrolled: Enrolled) -> None:
    """P-1: mã ghép đôi → device_id + token; gọi API có xác thực được."""
    api, _, _ = enrolled
    body = _heartbeat(api)
    assert body["latest_policy_version"] == 1


def test_token_refreshed_before_expiry_and_persisted(
    enrolled: tuple[AgentClient, CredentialStore, FakeClock],
) -> None:
    """P-1: gần hết hạn access (15') → tự refresh, lưu cặp token mới ngay (refresh cũ đã chết)."""
    api, store, clock = enrolled
    old = api.credentials
    clock.now += 900 - 30  # 30 s left < REFRESH_MARGIN_SEC
    _heartbeat(api)
    new = api.credentials
    assert new.access_token != old.access_token and new.refresh_token != old.refresh_token
    assert store.load() == new
    assert api.last_server_time is not None


def test_rejected_access_token_triggers_one_refresh(
    enrolled: tuple[AgentClient, CredentialStore, FakeClock], agent_http: TestClient
) -> None:
    """P-1: server trả 401 về token (vd sau khởi động lại) → refresh 1 lần rồi gọi lại."""
    api, store, _ = enrolled
    broken = api.credentials.with_tokens("v1.e30.AAAA", api.credentials.refresh_token)
    api2 = AgentClient(broken, store, agent_http)
    assert _heartbeat(api2)["latest_policy_version"] == 1
    assert api2.credentials.access_token != "v1.e30.AAAA"


def test_dead_refresh_token_requires_reenroll(
    enrolled: tuple[AgentClient, CredentialStore, FakeClock], agent_http: TestClient
) -> None:
    """P-1: refresh token cũ (đã xoay) bị từ chối → yêu cầu ghép đôi lại, không lặp vô hạn."""
    api, _, _ = enrolled
    stale = api.credentials
    api.refresh()  # rotates: `stale.refresh_token` is now dead
    zombie = AgentClient(stale.with_tokens("v1.e30.AAAA", stale.refresh_token), None, agent_http)
    with pytest.raises(ReenrollRequiredError):
        _heartbeat(zombie)


def test_revoked_device_stops_sync(
    enrolled: tuple[AgentClient, CredentialStore, FakeClock], family: tuple[TestClient, int]
) -> None:
    """F5-4: phụ huynh gỡ máy → agent nhận device_revoked, ngừng đồng bộ."""
    api, _, _ = enrolled
    parent, _ = family
    r = parent.delete(f"/parent/devices/{api.credentials.device_id}")
    assert r.status_code in (200, 204), r.text
    with pytest.raises(DeviceRevokedError):
        _heartbeat(api)
    with pytest.raises(DeviceRevokedError):
        api.refresh()


# -- real TLS (uvicorn) --------------------------------------------------------------------


def test_pinned_client_talks_to_lab_server(tls_server: tuple[int, make_lab_ca.LabTLS]) -> None:
    """F5-3: client pin đúng CA lab kết nối được server TLS thật."""
    port, tls = tls_server
    ca = tls.ca_cert.read_text(encoding="ascii")
    with make_http(f"https://localhost:{port}", ca, tls.ca_pin) as http:
        assert http.get("/healthz").status_code == 200


def test_server_with_other_ca_refused(
    tls_server: tuple[int, make_lab_ca.LabTLS], tmp_path: Path
) -> None:
    """F5-3: server trình chứng chỉ của CA khác (giả mạo/MITM) → bắt tay thất bại, không gửi gì."""
    port, _ = tls_server
    other = make_lab_ca.make(tmp_path / "other", ["localhost"])
    ca = other.ca_cert.read_text(encoding="ascii")
    with (
        make_http(f"https://localhost:{port}", ca, other.ca_pin) as http,
        pytest.raises(httpx.ConnectError),
    ):
        http.get("/healthz")


def test_cli_enroll_over_real_tls(
    tls_server: tuple[int, make_lab_ca.LabTLS],
    family: tuple[TestClient, int],
    tmp_path: Path,
) -> None:
    """P-1/F5-3: `python -m service enroll` qua TLS thật: lưu credentials + mốc giờ (chế độ dev)."""
    port, tls = tls_server
    parent, child_id = family
    data = tmp_path / "agentdata"
    args = build_parser().parse_args(
        [
            "enroll",
            "--server",
            f"https://localhost:{port}",
            "--code",
            _code(parent, child_id),
            "--ca-cert",
            str(tls.ca_cert),
            "--pin",
            tls.ca_pin,
        ]
    )
    env = {"OGK_AGENT_DATA_DIR": str(data)}
    protector, acl = FakeProtector(), FakeFolderAcl()
    assert cmd_enroll(args, env=env, protector=protector, acl=acl, guid=lambda: GUID) == 0
    creds = CredentialStore(data, protector).load()
    assert creds.child_id == child_id and creds.ca_pin == tls.ca_pin
    with AgentStore(data / "private" / "agent.db") as store:
        assert store.time_anchor() is not None
    # Second run without --force does not overwrite the enrollment.
    again = argparse.Namespace(**{**vars(args), "code": "XXXXXXXX"})
    assert cmd_enroll(again, env=env, protector=protector, acl=acl, guid=lambda: GUID) == 2


def test_cli_enroll_wrong_pin_refused(
    tls_server: tuple[int, make_lab_ca.LabTLS], tmp_path: Path
) -> None:
    """F5-3: pin gõ sai → từ chối trước khi kết nối, không tạo thư mục dữ liệu."""
    port, tls = tls_server
    wrong = spki_pin(make_lab_ca.make(tmp_path / "o", ["localhost"]).ca_cert.read_bytes())
    args = build_parser().parse_args(
        [
            "enroll",
            "--server",
            f"https://localhost:{port}",
            "--code",
            "ABCD2345",
            "--ca-cert",
            str(tls.ca_cert),
            "--pin",
            wrong,
        ]
    )
    data = tmp_path / "agentdata"
    with pytest.raises(PinMismatchError):
        cmd_enroll(args, env={"OGK_AGENT_DATA_DIR": str(data)}, protector=FakeProtector())
    assert not data.exists()


# -- signed policy end to end (F4-3) -------------------------------------------------------


def test_policy_from_server_verified_tamper_refused(
    enrolled: Enrolled, family: tuple[TestClient, int], tmp_path: Path
) -> None:
    """F4-3: luật thật được nhận; bản bị sửa trên đường → từ chối, giữ v1; PH đổi luật → v2."""
    api, _, _ = enrolled
    parent, child_id = family
    creds = api.credentials
    with AgentStore(tmp_path / "agent.db") as store:
        keeper = PolicyKeeper(store, creds.policy_verify_key, creds.child_id)
        v1 = keeper.offer(api.request("GET", "/api/v1/policy"))
        assert v1.version == 1 and v1.child_id == child_id

        body = parent.get(f"/parent/children/{child_id}/policy").json()["body"]
        body["quota"]["weekday_min"] = 60
        r = parent.post(f"/parent/children/{child_id}/policy", json=body)
        assert r.status_code == 201, r.text

        forged = api.request("GET", "/api/v1/policy")
        forged["body"]["quota"]["weekday_min"] = 600  # MITM / edited response
        with pytest.raises(PolicyRejected):
            keeper.offer(forged)
        assert keeper.version == 1

        v2 = keeper.offer(api.request("GET", "/api/v1/policy"))
        assert v2.version == 2 and v2.body["quota"]["weekday_min"] == 60
