"""HTTPS client of the agent: pinned TLS, enrollment, automatic token refresh (F5-3, P-1).

Usage::

    creds, info = enroll(server_url, code, ca_pem, ca_pin, fingerprint)
    store.save(creds)
    api = AgentClient(creds, store)
    api.request("POST", "/api/v1/heartbeat", json={...})

`AgentClient.request` refreshes the access token shortly before it expires and once more when
the server answers `401 token_expired|invalid_token|token_revoked`; rotated tokens are persisted
immediately (the old refresh token is dead on the server). `401 device_revoked` raises
`DeviceRevokedError`: the parent removed this computer, sync must stop and the tray says so.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from sync.credentials import Credentials, CredentialStore
from sync.tls import pinned_ssl_context

AGENT_VERSION = "0.1.0"
REFRESH_MARGIN_SEC = 60  # refresh this long before the access token expires
DEFAULT_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
_RETRY_AFTER_REFRESH = frozenset({"token_expired", "invalid_token", "token_revoked"})


class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str = "") -> None:
        super().__init__(f"{status} {code}: {detail}".strip())
        self.status, self.code, self.detail = status, code, detail


class DeviceRevokedError(ApiError):
    """The parent removed this device (F5-4): stop syncing, show it on the tray."""


class ReenrollRequiredError(ApiError):
    """The refresh token was refused: this machine must be enrolled again."""


@dataclass(frozen=True)
class EnrollInfo:
    server_time: float
    policy_version: int
    access_expires_in: int


def check_server_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("địa chỉ server phải là https://<máy chủ>[:cổng]")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise ValueError("địa chỉ server chỉ gồm https://<máy chủ>[:cổng]")
    return f"https://{parts.netloc}"


def make_http(server_url: str, ca_pem: str, ca_pin: str) -> httpx.Client:
    """httpx client that only talks to a server whose certificate chains to the pinned CA."""
    return httpx.Client(
        base_url=check_server_url(server_url),
        verify=pinned_ssl_context(ca_pem, ca_pin),
        timeout=DEFAULT_TIMEOUT,
        trust_env=False,  # ignore proxy/cert env vars: the pin is the only trust source
        follow_redirects=False,
        headers={"User-Agent": f"OpenGuardKids-Agent/{AGENT_VERSION}"},
    )


def _error(resp: httpx.Response) -> ApiError:
    code, detail = "http_error", ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            code = str(body.get("error") or code)
            detail = str(body.get("detail") or "")
    except ValueError:
        pass
    cls = DeviceRevokedError if code == "device_revoked" else ApiError
    return cls(resp.status_code, code, detail)


def _json(resp: httpx.Response) -> Any:
    if resp.status_code >= 400:
        raise _error(resp)
    return None if resp.status_code == 204 or not resp.content else resp.json()


def enroll(
    server_url: str,
    code: str,
    ca_pem: str,
    ca_pin: str,
    fingerprint: str,
    http: httpx.Client | None = None,
) -> tuple[Credentials, EnrollInfo]:
    """P-1: redeem the parent's one-time code over the pinned channel."""
    server_url = check_server_url(server_url)
    own = http is None
    http = http or make_http(server_url, ca_pem, ca_pin)
    payload = {"code": code.strip(), "fingerprint": fingerprint, "agent_version": AGENT_VERSION}
    try:
        body = _json(http.post("/api/v1/enroll", json=payload))
    finally:
        if own:
            http.close()
    creds = Credentials(
        server_url=server_url,
        device_id=body["device_id"],
        child_id=int(body["child_id"]),
        ca_pem=ca_pem,
        ca_pin=ca_pin,
        policy_verify_key=body.get("policy_verify_key"),
        access_token=body["access_token"],
        refresh_token=body["refresh_token"],
    )
    info = EnrollInfo(
        server_time=float(body["server_time"]),
        policy_version=int(body["policy_version"]),
        access_expires_in=int(body["access_expires_in"]),
    )
    return creds, info


class AgentClient:
    def __init__(
        self,
        creds: Credentials,
        store: CredentialStore | None = None,
        http: httpx.Client | None = None,
        clock: Callable[[], float] = time.monotonic,
        access_expires_in: float | None = None,
    ) -> None:
        self._creds = creds
        self._store = store
        self._http = http or make_http(creds.server_url, creds.ca_pem, creds.ca_pin)
        self._clock = clock
        self._lock = threading.RLock()
        # Unknown expiry (e.g. right after a restart) → use the token until the server says 401.
        self._expires_at = clock() + access_expires_in if access_expires_in else None
        self.last_server_time: float | None = None

    @property
    def credentials(self) -> Credentials:
        return self._creds

    def close(self) -> None:
        self._http.close()

    def access_token(self) -> str:
        """A token valid for at least REFRESH_MARGIN_SEC (refreshed if needed) — also for WS."""
        with self._lock:
            if self._expires_at is not None and self._clock() >= self._expires_at - (
                REFRESH_MARGIN_SEC
            ):
                self.refresh()
            return self._creds.access_token

    def refresh(self) -> None:
        with self._lock:
            creds = self._creds
            resp = self._http.post(
                "/api/v1/token/refresh",
                json={"device_id": creds.device_id, "refresh_token": creds.refresh_token},
                # Old access token lets the server revoke it right away (PROTOCOL P-1).
                headers={"Authorization": f"Bearer {creds.access_token}"},
            )
            if resp.status_code == 401:
                err = _error(resp)
                if isinstance(err, DeviceRevokedError):
                    raise err
                raise ReenrollRequiredError(err.status, err.code, err.detail)
            body = _json(resp)
            self._creds = self._creds.with_tokens(body["access_token"], body["refresh_token"])
            if self._store is not None:
                self._store.save(self._creds)  # old refresh token is dead: persist at once
            self._expires_at = self._clock() + float(body["access_expires_in"])
            self.last_server_time = float(body["server_time"])

    def request(self, method: str, path: str, json: Any = None) -> Any:
        """Authenticated call; returns parsed JSON (None for 204), raises ApiError otherwise."""
        resp = self._send(method, path, json)
        if resp.status_code == 401:
            err = _error(resp)
            if err.code not in _RETRY_AFTER_REFRESH:
                raise err
            self.refresh()
            resp = self._send(method, path, json)
        return _json(resp)

    def _send(self, method: str, path: str, json: Any) -> httpx.Response:
        token = self.access_token()
        return self._http.request(
            method, path, json=json, headers={"Authorization": f"Bearer {token}"}
        )
