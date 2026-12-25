"""Parent API: children and devices (F4-1, F5-4, F5-6).

Every lookup goes through ``app.db.scoping`` with the parent id from the server session;
ids of another family answer 404. Writes are CSRF-protected by the global middleware.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import DbSession, ParentPrincipal
from app.api.pagination import Page, PageNo, PageSize, paginate
from app.core.crypto import NICKNAME, FieldCipher
from app.core.policy_schema import PolicyBody
from app.core.ratelimit import client_ip, rate_limit, sensitive_limiter
from app.core.security import (
    LoginStatus,
    PasswordPolicyError,
    authenticate_parent,
    hash_password,
)
from app.core.signing import signing_key_from_settings
from app.core.websession import create_web_session, set_session_cookie
from app.db import scoping
from app.db.base import utcnow
from app.db.models import Child, ChildRequest, Device, Parent, Policy
from app.services.audit import AuditEntry, parent_entries, record_audit
from app.services.commands import active_devices, enqueue
from app.services.devices import revoke_device
from app.services.enrollment import create_enroll_code
from app.services.policy import (
    create_policy,
    default_policy_body,
    latest_policy,
    policy_body,
)
from app.services.privacy_consent import (
    PrivacyConsentOut,
    PrivacyField,
    get_privacy_consent,
    propose_privacy_open,
)
from app.services.reports import ChildReportOut, build_child_report, export_child_report_csv
from app.services.requests import RequestError, answer_request
from app.services.retention import purge_child_data

router = APIRouter(prefix="/parent", tags=["parent"])

AgeBand = Literal["6-11", "12-15", "16-17"]


# --- schemas --------------------------------------------------------------------------


def _clean_text(value: str) -> str:
    value = " ".join(value.split())
    if not value:
        raise ValueError("không được để trống")
    return value


class ChildCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nickname: str = Field(min_length=1, max_length=32)
    age_band: AgeBand

    _clean = field_validator("nickname")(_clean_text)


class ChildUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nickname: str | None = Field(default=None, min_length=1, max_length=32)
    age_band: AgeBand | None = None

    @field_validator("nickname")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return None if v is None else _clean_text(v)


class ChildOut(BaseModel):
    id: int
    nickname: str
    age_band: str
    device_count: int
    created_at: datetime


class DeviceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=1, max_length=64)

    _clean = field_validator("label")(_clean_text)


class DeviceOut(BaseModel):
    id: str
    child_id: int
    label: str
    revoked: bool
    revoked_at: datetime | None
    last_seen_at: datetime | None
    last_policy_version: int | None


class EnrollCodeOut(BaseModel):
    code: str
    expires_at: datetime
    # Seconds left by the server's clock: the dashboard counts down from this, so a phone
    # whose clock is off still shows the right time left (P-1, 10').
    ttl_seconds: int


class PolicyOut(BaseModel):
    id: int
    version: int
    created_at: datetime
    created_by: int | None
    body: PolicyBody  # `local_unlock_hash` is always null here (secret, D-025)
    local_unlock_set: bool = False


# --- helpers --------------------------------------------------------------------------


def get_cipher(request: Request) -> FieldCipher:
    return FieldCipher.from_settings(request.app.state.settings)


Cipher = Annotated[FieldCipher, Depends(get_cipher)]


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy.")


def _owned_child(db: Session, parent_id: int, child_id: int) -> Child:
    child = scoping.child_owned_by(db, parent_id, child_id)
    if child is None:
        raise _not_found()
    return child


def _owned_device(db: Session, parent_id: int, device_id: str) -> Device:
    device = scoping.device_owned_by(db, parent_id, device_id)
    if device is None:
        raise _not_found()
    return device


def _child_out(db: Session, cipher: FieldCipher, child: Child) -> ChildOut:
    count = db.scalar(select(func.count()).where(Device.child_id == child.id)) or 0
    return ChildOut(
        id=child.id,
        nickname=cipher.decrypt(child.nickname_enc, NICKNAME),
        age_band=child.age_band,
        device_count=count,
        created_at=child.created_at,
    )


def _device_out(device: Device) -> DeviceOut:
    return DeviceOut(
        id=device.id,
        child_id=device.child_id,
        label=device.label,
        revoked=device.revoked_at is not None,
        revoked_at=device.revoked_at,
        last_seen_at=device.last_seen_at,
        last_policy_version=device.last_policy_version,
    )


# --- children -------------------------------------------------------------------------


@router.get("/children")
def list_children(
    p: ParentPrincipal, db: DbSession, cipher: Cipher, page: PageNo = 1, page_size: PageSize = 20
) -> Page[ChildOut]:
    assert p.parent_id is not None
    rows, total = paginate(db, scoping.children_of(p.parent_id), page, page_size)
    return Page[ChildOut](
        items=[_child_out(db, cipher, c) for c in rows],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.post("/children", status_code=status.HTTP_201_CREATED)
def create_child(
    body: ChildCreate, request: Request, p: ParentPrincipal, db: DbSession, cipher: Cipher
) -> ChildOut:
    assert p.parent_id is not None
    child = Child(
        parent_id=p.parent_id,
        nickname_enc=cipher.encrypt(body.nickname, NICKNAME),
        age_band=body.age_band,
    )
    db.add(child)
    db.flush()
    record_audit(
        db,
        actor_type="parent",
        actor_id=p.parent_id,
        ip=client_ip(request),
        action="child.create",
        target_type="child",
        target_id=child.id,
        child_id=child.id,
        new={"age_band": body.age_band},
    )
    # F2-4: every child starts with the signed default policy (v1); the parent edits it
    # by creating new versions.
    create_policy(
        db,
        signing_key_from_settings(request.app.state.settings),
        child=child,
        body=default_policy_body(),
        parent=db.get(Parent, p.parent_id),
        ip=client_ip(request),
    )
    db.commit()
    return _child_out(db, cipher, child)


@router.get("/children/{child_id}")
def get_child(child_id: int, p: ParentPrincipal, db: DbSession, cipher: Cipher) -> ChildOut:
    assert p.parent_id is not None
    return _child_out(db, cipher, _owned_child(db, p.parent_id, child_id))


@router.patch("/children/{child_id}")
def update_child(
    child_id: int,
    body: ChildUpdate,
    request: Request,
    p: ParentPrincipal,
    db: DbSession,
    cipher: Cipher,
) -> ChildOut:
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    old: dict[str, Any] = {}
    new: dict[str, Any] = {}
    if body.age_band is not None and body.age_band != child.age_band:
        old["age_band"], new["age_band"] = child.age_band, body.age_band
        child.age_band = body.age_band
    if body.nickname is not None:
        child.nickname_enc = cipher.encrypt(body.nickname, NICKNAME)
        new["nickname"] = "changed"  # never log the plaintext of an encrypted column
    if new:
        record_audit(
            db,
            actor_type="parent",
            actor_id=p.parent_id,
            ip=client_ip(request),
            action="child.update",
            target_type="child",
            target_id=child.id,
            child_id=child.id,
            old=old or None,
            new=new,
        )
    db.commit()
    return _child_out(db, cipher, child)


@router.delete("/children/{child_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_child(child_id: int, request: Request, p: ParentPrincipal, db: DbSession) -> Response:
    """Delete a child profile with its devices, policies, events and requests (cascade).
    The audit row survives (audit_log.child_id is not a FK, D-011)."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    # Device rows go with the child (cascade): their tokens no longer resolve to a device.
    devices = db.scalar(select(func.count()).where(Device.child_id == child.id)) or 0
    record_audit(
        db,
        actor_type="parent",
        actor_id=p.parent_id,
        ip=client_ip(request),
        action="child.delete",
        target_type="child",
        target_id=child.id,
        child_id=child.id,
        old={"age_band": child.age_band, "devices": devices},
    )
    db.delete(child)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/children/{child_id}/enroll-code", status_code=status.HTTP_201_CREATED)
def new_enroll_code(
    child_id: int, request: Request, p: ParentPrincipal, db: DbSession
) -> EnrollCodeOut:
    """P-1: one-time pairing code (8 chars, 10 min). Creating it is the parent's recorded
    consent (audit ``enroll_code.create``, NĐ 13/2023). A new code cancels older unused ones.
    The code is shown once; only its HMAC digest is stored (F5-5)."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    code, expires_at = create_enroll_code(
        db,
        request.app.state.settings.hmac_key_bytes,
        parent_id=p.parent_id,
        child=child,
        ip=client_ip(request),
    )
    db.commit()
    ttl = max(0, int((expires_at - utcnow()).total_seconds()))
    return EnrollCodeOut(code=code, expires_at=expires_at, ttl_seconds=ttl)


def _policy_out(policy: Policy) -> PolicyOut:
    body = policy_body(policy)
    return PolicyOut(
        id=policy.id,
        version=policy.version,
        created_at=policy.created_at,
        created_by=policy.created_by,
        body=body.model_copy(update={"local_unlock_hash": None}),
        local_unlock_set=body.local_unlock_hash is not None,
    )


def _sign_and_push(
    db: Session, request: Request, child: Child, body: PolicyBody, parent_id: int
) -> PolicyOut:
    policy = create_policy(
        db,
        signing_key_from_settings(request.app.state.settings),
        child=child,
        body=body,
        parent=db.get(Parent, parent_id),
        ip=client_ip(request),
    )
    devices = active_devices(db, child.id)
    for d in devices:  # F4-2: agents fetch the new version now instead of at the next beat
        enqueue(db, d.id, "policy_updated", {"version": policy.version})
    db.commit()
    for d in devices:
        request.app.state.command_bus.notify(d.id)
    return _policy_out(policy)


def _current_unlock_hash(db: Session, child_id: int) -> str | None:
    current = latest_policy(db, child_id)
    return policy_body(current).local_unlock_hash if current is not None else None


@router.get("/children/{child_id}/policy")
def get_child_policy(child_id: int, p: ParentPrincipal, db: DbSession) -> PolicyOut:
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    policy = latest_policy(db, child.id)
    if policy is None:
        raise _not_found()
    return _policy_out(policy)


@router.post("/children/{child_id}/policy", status_code=status.HTTP_201_CREATED)
def new_child_policy(
    child_id: int, body: PolicyBody, request: Request, p: ParentPrincipal, db: DbSession
) -> PolicyOut:
    """F4-3: a change is a new signed version; older versions are never modified.

    The local unlock hash cannot be set here: whatever the client sends is replaced by the
    current one (use ``PUT …/local-unlock``)."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    body = body.model_copy(update={"local_unlock_hash": _current_unlock_hash(db, child.id)})
    return _sign_and_push(db, request, child, body, p.parent_id)


class LocalUnlockIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=256)  # parent account password (re-confirm)
    unlock_secret: str = Field(min_length=1, max_length=256)


@router.put("/children/{child_id}/local-unlock")
def set_local_unlock(
    child_id: int, body: LocalUnlockIn, request: Request, p: ParentPrincipal, db: DbSession
) -> PolicyOut:
    """D-002/D-025: set the secret a parent types **at the child's computer** to lift the
    rules after ``offline.max_days`` without server. Only its argon2id hash goes into a new
    signed policy version. Needs the account password again (403 wrong, 423 locked)."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    parent = db.get(Parent, p.parent_id)
    assert parent is not None
    check = authenticate_parent(db, parent.email, body.password)
    if check.status is not LoginStatus.OK:
        db.commit()  # keep the failure count (F5-1)
        if check.status is LoginStatus.LOCKED:
            raise HTTPException(status.HTTP_423_LOCKED, "Tạm khóa 15 phút do nhập sai nhiều lần.")
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu không đúng.")
    if body.unlock_secret == body.password:
        raise HTTPException(
            422,
            "Mật khẩu mở khóa tại máy phải khác mật khẩu đăng nhập.",
        )
    try:
        secret_hash = hash_password(body.unlock_secret)
    except PasswordPolicyError as exc:
        raise HTTPException(422, str(exc)) from exc
    current = latest_policy(db, child.id)
    rules = policy_body(current) if current is not None else default_policy_body()
    new_body = rules.model_copy(update={"local_unlock_hash": secret_hash})
    return _sign_and_push(db, request, child, new_body, p.parent_id)


# --- urgent commands (P-3, F4-2) ------------------------------------------------------


class CommandIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["lock_now", "unlock", "add_minutes"]
    minutes: Literal[15, 30, 60] | None = None  # add_minutes only (D-016 choices)
    reason: str | None = Field(default=None, min_length=1, max_length=80)  # lock_now (NT4)

    @model_validator(mode="after")
    def _args_match_type(self) -> CommandIn:
        if (self.type == "add_minutes") != (self.minutes is not None):
            raise ValueError("minutes chỉ dùng (và bắt buộc) với add_minutes")
        if self.reason is not None and self.type != "lock_now":
            raise ValueError("reason chỉ dùng với lock_now")
        return self


class CommandsOut(BaseModel):
    command_ids: list[int]


@router.post("/children/{child_id}/commands", status_code=status.HTTP_201_CREATED)
def send_command(
    child_id: int, body: CommandIn, request: Request, p: ParentPrincipal, db: DbSession
) -> CommandsOut:
    """P-3: lock now / unlock / add minutes on every active device of the child (< 5 s).

    ``set_by`` travels with the command so the child sees who did it (NT4)."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    devices = active_devices(db, child.id)
    if not devices:
        raise HTTPException(status.HTTP_409_CONFLICT, "Trẻ chưa có máy tính nào được kết nối.")
    parent = db.get(Parent, p.parent_id)
    assert parent is not None
    args: dict[str, Any] = {"set_by": parent.display_name}
    if body.minutes is not None:
        args["minutes"] = body.minutes
    if body.type == "lock_now":
        args["reason"] = body.reason
    cmds = [enqueue(db, d.id, body.type, args) for d in devices]
    record_audit(
        db,
        actor_type="parent",
        actor_id=p.parent_id,
        ip=client_ip(request),
        action=f"command.{body.type}",
        target_type="child",
        target_id=child.id,
        child_id=child.id,
        new={k: v for k, v in args.items() if k != "set_by"} | {"devices": len(cmds)},
    )
    db.commit()
    bus = request.app.state.command_bus
    for d in devices:
        bus.notify(d.id)
    return CommandsOut(command_ids=[c.id for c in cmds])


# --- child requests inbox (NT3, D-016) -----------------------------------------------


class RequestOut(BaseModel):
    id: int
    child_id: int
    kind: str
    subject: str | None
    reason_code: str | None
    status: str
    response: str | None
    created_at: datetime
    responded_at: datetime | None


class AnswerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "deny"]
    minutes: Literal[15, 30, 60] | None = None  # approve more_time only (D-016)
    response: str | None = Field(default=None, max_length=280)  # a short note for the child


class AnswerOut(BaseModel):
    request: RequestOut
    command_ids: list[int]


def _request_out(r: ChildRequest) -> RequestOut:
    return RequestOut(
        id=r.id,
        child_id=r.child_id,
        kind=r.kind,
        subject=r.subject,
        reason_code=r.reason_code,
        status=r.status,
        response=r.response,
        created_at=r.created_at,
        responded_at=r.responded_at,
    )


@router.get("/requests")
def list_requests(
    p: ParentPrincipal,
    db: DbSession,
    child_id: int | None = None,
    status_: Annotated[
        Literal["pending", "approved", "denied"] | None, Query(alias="status")
    ] = None,
    page: PageNo = 1,
    page_size: PageSize = 50,
) -> Page[RequestOut]:
    """NT3: the child's requests, newest first; scoped in SQL (IDOR)."""
    assert p.parent_id is not None
    stmt = scoping.requests_of(p.parent_id, child_id)
    if status_ is not None:
        stmt = stmt.where(ChildRequest.status == status_)
    rows, total = paginate(db, stmt, page, page_size)
    return Page[RequestOut](
        items=[_request_out(r) for r in rows], page=page, page_size=page_size, total=total
    )


@router.post("/requests/{request_id}/answer")
def answer(
    request_id: int, body: AnswerIn, request: Request, p: ParentPrincipal, db: DbSession
) -> AnswerOut:
    """NT3 + D-016: approve (with 15/30/60 minutes for more_time) or deny; the tray shows the
    answer. Another parent's request looks missing (404)."""
    assert p.parent_id is not None
    req = scoping.request_owned_by(db, p.parent_id, request_id)
    if req is None:
        raise _not_found()
    parent = db.get(Parent, p.parent_id)
    assert parent is not None
    try:
        result = answer_request(
            db,
            req,
            parent,
            approve=body.decision == "approve",
            minutes=body.minutes,
            response=body.response,
            ip=client_ip(request),
        )
    except RequestError as exc:
        code = 409 if exc.code == "already_answered" else 422
        raise HTTPException(code, exc.message) from None
    db.commit()
    bus = request.app.state.command_bus
    for device_id in result.device_ids:
        bus.notify(device_id)
    return AnswerOut(request=_request_out(result.request), command_ids=result.command_ids)


# --- delete all data of a child (F3-4) ------------------------------------------------


class PurgeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=256)  # re-confirm: irreversible action


class PurgeOut(BaseModel):
    deleted_events: int
    deleted_requests: int
    command_ids: list[int]


@router.post(
    "/children/{child_id}/purge",
    dependencies=[Depends(rate_limit(sensitive_limiter))],
)
def purge_child(
    child_id: int, body: PurgeIn, request: Request, p: ParentPrincipal, db: DbSession
) -> PurgeOut:
    """F3-4 "Xóa toàn bộ dữ liệu của con tôi": server now, agents via ``purge_data``.

    The parent types their password again; wrong password counts toward the login
    lockout (F5-1): 403 wrong, 423 locked."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    parent = db.get(Parent, p.parent_id)
    assert parent is not None
    check = authenticate_parent(db, parent.email, body.password)
    if check.status is not LoginStatus.OK:
        db.commit()  # keep the failure count
        if check.status is LoginStatus.LOCKED:
            raise HTTPException(status.HTTP_423_LOCKED, "Tạm khóa 15 phút do nhập sai nhiều lần.")
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu không đúng.")
    result = purge_child_data(db, child, parent_id=p.parent_id, ip=client_ip(request))
    db.commit()
    bus = request.app.state.command_bus
    for d in active_devices(db, child.id):
        bus.notify(d.id)
    return PurgeOut(
        deleted_events=result.events,
        deleted_requests=result.requests,
        command_ids=result.command_ids,
    )


# --- devices --------------------------------------------------------------------------


@router.get("/devices")
def list_devices(
    p: ParentPrincipal,
    db: DbSession,
    child_id: int | None = None,
    page: PageNo = 1,
    page_size: PageSize = 20,
) -> Page[DeviceOut]:
    assert p.parent_id is not None
    rows, total = paginate(db, scoping.devices_of(p.parent_id, child_id), page, page_size)
    return Page[DeviceOut](
        items=[_device_out(d) for d in rows], page=page, page_size=page_size, total=total
    )


@router.get("/devices/{device_id}")
def get_device(device_id: str, p: ParentPrincipal, db: DbSession) -> DeviceOut:
    assert p.parent_id is not None
    return _device_out(_owned_device(db, p.parent_id, device_id))


@router.patch("/devices/{device_id}")
def rename_device(
    device_id: str, body: DeviceUpdate, request: Request, p: ParentPrincipal, db: DbSession
) -> DeviceOut:
    assert p.parent_id is not None
    device = _owned_device(db, p.parent_id, device_id)
    if body.label != device.label:
        record_audit(
            db,
            actor_type="parent",
            actor_id=p.parent_id,
            ip=client_ip(request),
            action="device.rename",
            target_type="device",
            target_id=device.id,
            child_id=device.child_id,
            old={"label": device.label},
            new={"label": body.label},
        )
        device.label = body.label
    db.commit()
    return _device_out(device)


@router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_device(device_id: str, request: Request, p: ParentPrincipal, db: DbSession) -> Response:
    """Remove (revoke) a device: its tokens stop working immediately (F5-4)."""
    assert p.parent_id is not None
    device = _owned_device(db, p.parent_id, device_id)
    if revoke_device(db, device):
        record_audit(
            db,
            actor_type="parent",
            actor_id=p.parent_id,
            ip=client_ip(request),
            action="device.revoke",
            target_type="device",
            target_id=device.id,
            child_id=device.child_id,
            new={"revoked": True},
        )
    db.commit()
    request.app.state.command_bus.disconnect(device.id)  # close its WebSocket now
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- audit (F4-4) ---------------------------------------------------------------------


@router.get("/audit")
def list_audit(
    p: ParentPrincipal,
    db: DbSession,
    child_id: int | None = None,
    page: PageNo = 1,
    page_size: PageSize = 50,
) -> Page[AuditEntry]:
    """F4-4: who changed what, when, from which IP, old and new values — newest first.

    Scoped in SQL by ``scoping.audit_of``: a foreign ``child_id`` simply yields nothing,
    while entries about this parent's purged children stay visible (D-011)."""
    assert p.parent_id is not None
    rows, total = paginate(db, scoping.audit_of(p.parent_id, child_id), page, page_size)
    return Page[AuditEntry](
        items=parent_entries(db, rows), page=page, page_size=page_size, total=total
    )


# --- reports & child-view switch (F3-2, F3-6, NT5) -----------------------------------


@router.get("/children/{child_id}/report")
def get_child_report(
    child_id: int,
    p: ParentPrincipal,
    db: DbSession,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> ChildReportOut:
    """F3-2: aggregated daily/weekly usage, top 10 apps & domains, and block counts."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    return build_child_report(db, child.id, days=days)


@router.get("/children/{child_id}/report.csv")
def download_child_report_csv(
    child_id: int,
    p: ParentPrincipal,
    db: DbSession,
    cipher: Cipher,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> Response:
    """F3-6: export weekly/monthly report as UTF-8 BOM CSV."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    nickname = cipher.decrypt(child.nickname_enc, NICKNAME)
    csv_body = export_child_report_csv(db, child.id, nickname, days=days)
    return Response(
        content=csv_body.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="openguard-report-{child.id}-{days}d.csv"'
        },
    )


@router.post("/children/{child_id}/child-view-session")
def open_child_view_session(
    child_id: int,
    response: Response,
    request: Request,
    p: ParentPrincipal,
    db: DbSession,
) -> dict[str, str]:
    """Switch browser session into read-only ``child_view`` mode for one child (NT5, F5-6)."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    raw_id, row = create_web_session(db, "child_view", child_id=child.id)
    record_audit(
        db,
        actor_type="parent",
        actor_id=p.parent_id,
        ip=client_ip(request),
        action="child_view.open",
        target_type="child",
        target_id=child.id,
        child_id=child.id,
    )
    db.commit()
    set_session_cookie(response, raw_id)
    return {"role": row.role, "csrf_token": row.csrf_token, "redirect": "/child-view"}


class PrivacyProposalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    field: PrivacyField


@router.get("/children/{child_id}/privacy")
def get_child_privacy_state(
    child_id: int,
    p: ParentPrincipal,
    db: DbSession,
) -> PrivacyConsentOut:
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    return get_privacy_consent(db, child.id)


@router.post("/children/{child_id}/privacy-proposal")
def request_child_privacy_open(
    child_id: int,
    body: PrivacyProposalIn,
    request: Request,
    p: ParentPrincipal,
    db: DbSession,
) -> PrivacyConsentOut:
    """Parent respectfully asks the child to re-enable a hidden detailed ranking box."""
    assert p.parent_id is not None
    child = _owned_child(db, p.parent_id, child_id)
    res = propose_privacy_open(
        db,
        parent_id=p.parent_id,
        child_id=child.id,
        field=body.field,
        ip=client_ip(request),
    )
    db.commit()
    return res
