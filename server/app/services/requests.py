"""Child requests (NT3): the child asks from the tray, the parent answers on the dashboard.

* ``create_request`` — from the agent (device token). Only a predefined ``reason_code``
  (D-007, no free text); ``more_time`` carries no subject and no minutes (D-016); a
  ``wrong_block`` subject is an app file name or a registrable domain (NT2). The same pending
  request sent again within 10 minutes returns the existing one; at most 20 per hour per device.
* ``answer_request`` — from the parent. Approving ``more_time`` sends ``add_minutes`` with the
  minutes the parent picked (15/30/60); every answer sends ``request_answered`` so the tray shows
  it (NT3: every request gets a reply). Audited as ``request.answer``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import ChildRequest, Device, Parent
from app.services.audit import record_audit
from app.services.commands import active_devices, enqueue

DEDUP_WINDOW = timedelta(minutes=10)
HOURLY_LIMIT = 20
RESPONSE_MAX = 280


class RequestError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(code)
        self.code, self.message = code, message


def create_request(
    db: Session,
    device: Device,
    *,
    kind: str,
    subject: str | None,
    reason_code: str,
    now: datetime | None = None,
) -> tuple[ChildRequest, bool]:
    """→ (request, created). ``subject`` is already validated/normalised by the API layer."""
    now = now or utcnow()
    same = db.scalar(
        select(ChildRequest).where(
            ChildRequest.device_id == device.id,
            ChildRequest.kind == kind,
            ChildRequest.subject.is_(None) if subject is None else ChildRequest.subject == subject,
            ChildRequest.status == "pending",
            ChildRequest.created_at >= now - DEDUP_WINDOW,
        )
    )
    if same is not None:
        return same, False
    recent = db.scalar(
        select(func.count(ChildRequest.id)).where(
            ChildRequest.device_id == device.id,
            ChildRequest.created_at >= now - timedelta(hours=1),
        )
    )
    if (recent or 0) >= HOURLY_LIMIT:
        raise RequestError("too_many", "Em đã gửi nhiều yêu cầu rồi. Chờ bố mẹ trả lời nhé.")
    req = ChildRequest(
        child_id=device.child_id,
        device_id=device.id,
        kind=kind,
        subject=subject,
        reason_code=reason_code,
        status="pending",
        created_at=now,
    )
    db.add(req)
    db.flush()
    return req, True


@dataclass(frozen=True)
class AnswerResult:
    request: ChildRequest
    command_ids: list[int]
    device_ids: list[str]


def answer_request(
    db: Session,
    req: ChildRequest,
    parent: Parent,
    *,
    approve: bool,
    minutes: int | None,
    response: str | None,
    ip: str | None = None,
    now: datetime | None = None,
) -> AnswerResult:
    if req.status != "pending":
        raise RequestError("already_answered", "Yêu cầu này đã được trả lời.")
    if approve and req.kind == "more_time" and minutes is None:
        raise RequestError("minutes_required", "Chọn số phút cho thêm (15, 30 hoặc 60).")
    if minutes is not None and not (approve and req.kind == "more_time"):
        raise RequestError("minutes_not_allowed", "Chỉ chọn số phút khi đồng ý cho thêm giờ.")
    now = now or utcnow()
    req.status = "approved" if approve else "denied"
    req.response = response.strip()[:RESPONSE_MAX] if response and response.strip() else None
    req.responded_at = now
    devices = active_devices(db, req.child_id)
    args: dict[str, Any] = {
        "request_id": req.id,
        "status": req.status,
        "set_by": parent.display_name,
    }
    if minutes is not None:
        args["minutes"] = minutes
    if req.response:
        args["response"] = req.response
    cmds = []
    for d in devices:
        if minutes is not None:
            cmds.append(
                enqueue(
                    db, d.id, "add_minutes", {"minutes": minutes, "set_by": parent.display_name}
                )
            )
        cmds.append(enqueue(db, d.id, "request_answered", args))
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent.id,
        ip=ip,
        action="request.answer",
        target_type="child_request",
        target_id=req.id,
        child_id=req.child_id,
        new={"kind": req.kind, "status": req.status, "minutes": minutes},
    )
    db.flush()
    return AnswerResult(req, [c.id for c in cmds], [d.id for d in devices])
