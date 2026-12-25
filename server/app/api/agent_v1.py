"""Agent API ``/api/v1`` (PROTOCOL P-1…P-4). Bearer tokens, no cookies, no CSRF.

``device_id``/``child_id`` always come from the verified token, never from the body.
Errors use the PROTOCOL shape ``{"error": "<code>", "detail": "<msg>"}``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from fastapi import (
    APIRouter,
    Depends,
    Header,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocketState

from app.api.deps import DbSession
from app.core.device_tokens import ACCESS_TTL, AccessClaims, TokenError, verify_access_token
from app.core.domains import normalize_host, registrable_domain
from app.core.ratelimit import RateLimiter, client_ip, rate_limit
from app.core.signing import policy_verify_key_b64
from app.db.base import utcnow
from app.db.models import Device
from app.services import commands
from app.services.child_view_link import LINK_PATH_PREFIX, create_link
from app.services.commands import CLOSE, CommandBus
from app.services.enrollment import authenticate_device, enroll_device, refresh_tokens
from app.services.events import MAX_BATCH, IncomingEvent, ingest_events
from app.services.heartbeat import process_heartbeat
from app.services.policy import latest_policy, signed_document
from app.services.requests import RequestError, create_request
from app.services.uninstall import UninstallStatus, verify_uninstall

router = APIRouter(prefix="/api/v1", tags=["agent"])

# A code is 8 chars from 32 symbols and lives 10 minutes; this keeps guessing hopeless.
enroll_limiter = RateLimiter(10, 60.0)
refresh_limiter = RateLimiter(30, 60.0)
uninstall_limiter = RateLimiter(10, 60.0)
request_limiter = RateLimiter(10, 60.0)
child_view_link_limiter = RateLimiter(10, 60.0)

_STATUS = {
    "invalid_code": status.HTTP_400_BAD_REQUEST,
}


def token_error_response(exc: TokenError) -> JSONResponse:
    code = _STATUS.get(exc.code, status.HTTP_401_UNAUTHORIZED)
    headers = {"WWW-Authenticate": "Bearer"} if code == status.HTTP_401_UNAUTHORIZED else None
    return JSONResponse({"error": exc.code, "detail": exc.detail}, code, headers=headers)


# --- authentication dependency --------------------------------------------------------


@dataclass(frozen=True)
class DevicePrincipal:
    device_id: str
    child_id: int
    claims: AccessClaims


def _bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    return token.strip() if scheme.lower() == "bearer" and token.strip() else None


def current_device(
    request: Request,
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> DevicePrincipal:
    token = _bearer(authorization)
    if token is None:
        raise TokenError("invalid_token", "Thiếu access token.")
    hmac_key = request.app.state.settings.hmac_key_bytes
    device, claims = authenticate_device(db, hmac_key, token)
    return DevicePrincipal(device_id=device.id, child_id=device.child_id, claims=claims)


CurrentDevice = Annotated[DevicePrincipal, Depends(current_device)]


# --- schemas --------------------------------------------------------------------------


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=16)
    # sha256(MachineGuid || salt) computed on the agent: never the raw machine id (NT2).
    fingerprint: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    agent_version: str = Field(pattern=r"^[0-9A-Za-z.+-]{1,32}$")

    @field_validator("fingerprint")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class TokensOut(BaseModel):
    access_token: str
    access_expires_in: int
    refresh_token: str
    server_time: float


class EnrollOut(TokensOut):
    device_id: str
    child_id: int
    policy_version: int
    policy_verify_key: str | None


class RefreshIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: str = Field(min_length=1, max_length=36)
    refresh_token: str = Field(min_length=1, max_length=128)


class QuotaUsed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    daily: int = Field(ge=0, le=86_400)
    groups: dict[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,23}$")], int] = Field(
        default_factory=dict, max_length=20
    )


class ClockTamper(BaseModel):
    model_config = ConfigDict(extra="forbid")
    detected: bool = False
    delta_sec: float = Field(default=0, ge=-10 * 365 * 86_400, le=10 * 365 * 86_400)


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_version: int = Field(ge=0)
    state: Literal["active", "idle", "locked", "offline_grace", "no_tray"]
    # Validated for the agent's sake but not stored: no usage counters are kept from
    # heartbeats (NT2); usage reaches the server only as F3-1 events.
    quota_used_sec: QuotaUsed
    client_wall_time: float = Field(gt=0)
    mono_elapsed: float = Field(ge=0)
    clock_tamper: ClockTamper = Field(default_factory=ClockTamper)
    acked_command_ids: list[int] = Field(default_factory=list, max_length=100)


class CommandOut(BaseModel):
    id: int
    type: str
    args: dict[str, Any]


class HeartbeatOut(BaseModel):
    server_time: float
    latest_policy_version: int
    commands: list[CommandOut]


EventType = Literal[
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
]
APP_EVENT_TYPES = frozenset({"app_start", "app_stop", "blocked_app"})
DOMAIN_EVENT_TYPES = frozenset({"domain_query", "blocked_domain"})
# Characters that only appear in URLs, paths or free text — never in an F3-1 subject.
_URL_CHARS = re.compile(r"[/\\?#@:%&=]")
_APP_RE = re.compile(r"^[A-Za-z0-9 _.()+\-]{1,60}\.exe$", re.IGNORECASE)
_TOKEN_RE = re.compile(r"^[a-z0-9_.\-]{1,64}$")
MAX_FUTURE_SEC = 86_400


class EventIn(BaseModel):
    """F3-1: only these fields; ``device_id``/``child_id`` come from the token."""

    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    ts: float = Field(gt=0)
    type: EventType
    subject: str = Field(min_length=1, max_length=253)
    duration_sec: int = Field(default=0, ge=0, le=86_400)
    policy_id: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _subject(self) -> EventIn:
        """NT2: subject is an app file name or a registrable domain, never a URL."""
        raw = self.subject.strip()
        if _URL_CHARS.search(raw) or "  " in raw:
            raise ValueError("subject không được là URL, đường dẫn hay câu chữ tự do")
        if self.type in APP_EVENT_TYPES:
            if not _APP_RE.match(raw):
                raise ValueError("subject của sự kiện ứng dụng phải là tên file .exe")
            self.subject = raw.lower()
        elif self.type in DOMAIN_EVENT_TYPES:
            host = normalize_host(raw)
            if host is None:
                raise ValueError("subject của sự kiện tên miền phải là tên miền")
            self.subject = registrable_domain(host)  # never keep full host names
        else:
            if not _TOKEN_RE.match(raw.lower()):
                raise ValueError("subject phải là mã ngắn (vd daily, games, example.test)")
            self.subject = raw.lower()
        if self.ts > time.time() + MAX_FUTURE_SEC:
            raise ValueError("ts ở tương lai quá xa")
        return self


class EventsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[EventIn] = Field(min_length=1, max_length=MAX_BATCH)


class EventsOut(BaseModel):
    accepted: int
    duplicates: int
    expired: int


# --- endpoints ------------------------------------------------------------------------


@router.post(
    "/enroll",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(enroll_limiter))],
)
def enroll(body: EnrollIn, request: Request, db: DbSession) -> EnrollOut:
    """P-1: redeem the parent's one-time code (the parent's consent was recorded when the
    code was created)."""
    settings = request.app.state.settings
    result = enroll_device(
        db,
        settings.hmac_key_bytes,
        raw_code=body.code,
        fingerprint=body.fingerprint,
        ip=client_ip(request),
    )
    verify_key = policy_verify_key_b64(settings)
    db.commit()
    tokens = result.tokens
    return EnrollOut(
        device_id=result.device.id,
        child_id=result.device.child_id,
        access_token=tokens.access_token,
        access_expires_in=int(ACCESS_TTL.total_seconds()),
        refresh_token=tokens.refresh_token,
        server_time=utcnow().timestamp(),
        policy_version=result.policy_version,
        policy_verify_key=verify_key,
    )


@router.post("/token/refresh", dependencies=[Depends(rate_limit(refresh_limiter))])
def token_refresh(
    body: RefreshIn,
    request: Request,
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> TokensOut:
    """Rotate the token pair. The old refresh token stops working; the old access token,
    if sent as Bearer, is put on the revocation list."""
    hmac_key = request.app.state.settings.hmac_key_bytes
    previous: AccessClaims | None = None
    old_access = _bearer(authorization)
    if old_access is not None:
        try:
            previous = verify_access_token(hmac_key, old_access)
        except TokenError:
            previous = None  # expired or junk: nothing left to revoke
    pair = refresh_tokens(
        db,
        hmac_key,
        device_id=body.device_id,
        refresh_token=body.refresh_token,
        previous_access=previous,
    )
    db.commit()
    return TokensOut(
        access_token=pair.access_token,
        access_expires_in=int(ACCESS_TTL.total_seconds()),
        refresh_token=pair.refresh_token,
        server_time=utcnow().timestamp(),
    )


@router.get("/policy", response_model=None)
def get_policy(dev: CurrentDevice, db: DbSession) -> dict[str, Any] | JSONResponse:
    """F4-3: latest signed policy of the token's child. The agent verifies ``sig`` with the
    Ed25519 public key from enrollment and refuses a bad signature or an older version."""
    policy = latest_policy(db, dev.child_id)
    if policy is None:
        return JSONResponse(
            {"error": "no_policy", "detail": "Chưa có chính sách cho trẻ này."},
            status.HTTP_404_NOT_FOUND,
        )
    return signed_document(policy)


@router.post("/heartbeat")
def heartbeat(
    body: HeartbeatIn, request: Request, dev: CurrentDevice, db: DbSession
) -> HeartbeatOut:
    """P-2 (every 60 s): server time for the agent's clock check (M6), latest policy
    version, pending commands; clock tampering goes to the audit log (F1-5, D-005)."""
    device = db.get(Device, dev.device_id)
    assert device is not None  # authenticate_device just loaded it
    result = process_heartbeat(
        db,
        device,
        policy_version=body.policy_version,
        client_wall_time=body.client_wall_time,
        agent_tamper_detected=body.clock_tamper.detected,
        agent_tamper_delta_sec=body.clock_tamper.delta_sec,
        acked_command_ids=body.acked_command_ids,
        ip=client_ip(request),
        state=body.state,
    )
    db.commit()
    return HeartbeatOut(
        server_time=result.server_time.timestamp(),
        latest_policy_version=result.latest_policy_version,
        commands=[CommandOut(**c) for c in result.commands],
    )


@router.post("/events")
def post_events(body: EventsIn, request: Request, dev: CurrentDevice, db: DbSession) -> EventsOut:
    """F3-1/P-4: a batch of up to 500 events; re-sending a batch is safe (idempotency key).
    Any event with a URL-like subject rejects the whole batch (422, NT2)."""
    device = db.get(Device, dev.device_id)
    assert device is not None
    result = ingest_events(
        db,
        device,
        [
            IncomingEvent(
                idempotency_key=e.idempotency_key,
                ts=e.ts,
                type=e.type,
                subject=e.subject,
                duration_sec=e.duration_sec,
                policy_id=e.policy_id,
            )
            for e in body.events
        ],
        retention_days=request.app.state.settings.retention_days,
    )
    return EventsOut(accepted=result.accepted, duplicates=result.duplicates, expired=result.expired)


# --- child requests (NT3, D-007, D-016) ----------------------------------------------


class RequestIn(BaseModel):
    """No minutes (the parent picks them, D-016), no free text (D-007)."""

    model_config = ConfigDict(extra="forbid")
    kind: Literal["more_time", "wrong_block"]
    subject: str | None = Field(default=None, min_length=1, max_length=253)
    reason_code: Literal["homework", "almost_done", "wrong_block", "other"]

    @model_validator(mode="after")
    def _subject(self) -> RequestIn:
        if self.kind == "more_time":
            if self.subject is not None:
                raise ValueError("more_time không có subject")
            return self
        raw = (self.subject or "").strip()
        if not raw or _URL_CHARS.search(raw) or " " in raw:
            raise ValueError("subject phải là tên ứng dụng .exe hoặc tên miền, không phải URL")
        if raw.lower().endswith(".exe"):
            if not _APP_RE.match(raw):
                raise ValueError("tên ứng dụng không hợp lệ")
            self.subject = raw.lower()
            return self
        host = normalize_host(raw)
        if host is None:
            raise ValueError("subject phải là tên miền")
        self.subject = registrable_domain(host)  # NT2: second-level domain only
        return self


@router.post(
    "/requests",
    status_code=status.HTTP_201_CREATED,
    response_model=None,
    dependencies=[Depends(rate_limit(request_limiter))],
)
def post_request(
    body: RequestIn, dev: CurrentDevice, db: DbSession
) -> dict[str, Any] | JSONResponse:
    """NT3: "Xin thêm giờ" / "Em nghĩ trang này bị chặn nhầm" from the tray, via the service."""
    device = db.get(Device, dev.device_id)
    assert device is not None
    try:
        req, created = create_request(
            db, device, kind=body.kind, subject=body.subject, reason_code=body.reason_code
        )
    except RequestError as exc:
        return JSONResponse({"error": exc.code, "detail": exc.message}, status_code=429)
    db.commit()
    return {"request_id": req.id, "created": created}


@router.post(
    "/child-view-link",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(child_view_link_limiter))],
)
def post_child_view_link(dev: CurrentDevice, db: DbSession) -> dict[str, Any]:
    """D-009: the tray's "Xem cả tuần" button → a one-time, 5-minute link to the child-view
    page for this device's child. Only the token's hash is stored."""
    device = db.get(Device, dev.device_id)
    assert device is not None
    raw, expires_at = create_link(db, device)
    db.commit()
    ttl = max(0, int((expires_at - utcnow()).total_seconds()))
    return {"path": f"{LINK_PATH_PREFIX}{raw}", "ttl_seconds": ttl}


# --- commands: ack + WebSocket (P-3, F4-2) --------------------------------------------


class UninstallIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=256)


@router.post(
    "/uninstall", response_model=None, dependencies=[Depends(rate_limit(uninstall_limiter))]
)
def uninstall(
    body: UninstallIn, request: Request, dev: CurrentDevice, db: DbSession
) -> dict[str, bool] | JSONResponse:
    """F4-5/D-015: check the parent's password typed on the child's computer before the
    service removes itself. 5 wrong → 15 min lockout (F5-1); audited either way."""
    device = db.get(Device, dev.device_id)
    assert device is not None
    result = verify_uninstall(db, device, body.password, ip=client_ip(request))
    db.commit()
    if result.status is UninstallStatus.LOCKED:
        return JSONResponse({"error": "locked"}, status_code=423)
    if result.status is UninstallStatus.WRONG_PASSWORD:
        return JSONResponse({"error": "wrong_password"}, status_code=403)
    return {"ok": True}


@router.post("/commands/{command_id}/ack", status_code=status.HTTP_204_NO_CONTENT)
def ack_command(command_id: int, dev: CurrentDevice, db: DbSession) -> Response:
    """Ack without a WebSocket. Another device's command looks like a missing one (404)."""
    if not commands.owns_command(db, dev.device_id, command_id):
        return JSONResponse(
            {"error": "not_found", "detail": "Không tìm thấy lệnh."}, status.HTTP_404_NOT_FOUND
        )
    commands.ack(db, dev.device_id, [command_id])
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


WS_AUTH_TIMEOUT_SEC = 10.0
WS_CLOSE_AUTH = 4401
WS_CLOSE_BAD_FRAME = 4400
WS_MAX_PENDING = 50


def _ws_authenticate(app: Any, token: str) -> tuple[str, float]:
    with app.state.session_factory() as db:
        device, claims = authenticate_device(db, app.state.settings.hmac_key_bytes, token)
        return device.id, claims.expires_at.timestamp()


def _ws_pending(app: Any, device_id: str) -> list[dict[str, Any]]:
    with app.state.session_factory() as db:
        out = commands.pending(db, device_id, WS_MAX_PENDING)
        db.commit()
        return out


def _ws_ack(app: Any, device_id: str, command_id: int) -> None:
    with app.state.session_factory() as db:
        commands.ack(db, device_id, [command_id])
        db.commit()


def _frame(raw: str) -> dict[str, Any] | None:
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) and isinstance(data.get("type"), str) else None


@router.websocket("/ws")
async def command_socket(ws: WebSocket) -> None:
    """P-3: push urgent commands (lock now, unlock, +minutes) in well under 5 s (F4-2).

    First frame ``{"type": "auth", "access_token": …}`` within 10 s, else close 4401.
    Then: every unacked command is sent; new ones arrive as soon as they are committed;
    ``ping`` → ``pong``; ``ack`` → ``ack_ok``. The socket closes (4401) when the access
    token expires or the parent removes the device; the agent refreshes and reconnects.
    """
    await ws.accept()
    app = ws.app
    try:
        first = _frame(await asyncio.wait_for(ws.receive_text(), WS_AUTH_TIMEOUT_SEC))
    except (TimeoutError, WebSocketDisconnect):
        await _close(ws, WS_CLOSE_AUTH)
        return
    token = first.get("access_token") if first and first["type"] == "auth" else None
    if not isinstance(token, str) or not token:
        await _close(ws, WS_CLOSE_AUTH)
        return
    try:
        device_id, expires_at = await run_in_threadpool(_ws_authenticate, app, token)
    except TokenError:
        await _close(ws, WS_CLOSE_AUTH)
        return

    bus: CommandBus = app.state.command_bus
    sub = bus.subscribe(device_id)
    sent: set[int] = set()
    receive: asyncio.Task[str] | None = None
    wake: asyncio.Task[str] | None = None

    async def flush() -> None:
        for cmd in await run_in_threadpool(_ws_pending, app, device_id):
            if cmd["id"] not in sent:
                await ws.send_json(cmd)
                sent.add(cmd["id"])

    try:
        await ws.send_json({"type": "auth_ok", "server_time": time.time()})
        await flush()
        receive = asyncio.ensure_future(ws.receive_text())
        wake = asyncio.ensure_future(sub.queue.get())
        while True:
            remaining = expires_at - time.time()
            if remaining <= 0:
                await _close(ws, WS_CLOSE_AUTH)
                return
            done, _ = await asyncio.wait(
                {receive, wake}, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
            )
            if wake in done:
                if wake.result() == CLOSE:
                    await _close(ws, WS_CLOSE_AUTH)
                    return
                await flush()
                wake = asyncio.ensure_future(sub.queue.get())
            if receive in done:
                frame = _frame(receive.result())  # raises WebSocketDisconnect on close
                if frame is None or frame["type"] not in {"ping", "ack"}:
                    await _close(ws, WS_CLOSE_BAD_FRAME)
                    return
                if frame["type"] == "ping":
                    await ws.send_json({"type": "pong", "server_time": time.time()})
                else:
                    command_id = frame.get("id")
                    if isinstance(command_id, int) and not isinstance(command_id, bool):
                        await run_in_threadpool(_ws_ack, app, device_id, command_id)
                        await ws.send_json({"type": "ack_ok", "id": command_id})
                receive = asyncio.ensure_future(ws.receive_text())
    except WebSocketDisconnect:
        return
    finally:
        for task in (receive, wake):
            if task is not None and not task.done():
                task.cancel()
        bus.unsubscribe(sub)


async def _close(ws: WebSocket, code: int) -> None:
    if ws.client_state == WebSocketState.CONNECTED:
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await ws.close(code)
