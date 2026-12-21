"""Audit trail: writer, policy diff and readers for parents and children (F4-4, NT5).

Every change records who (``actor_type``/``actor_id``), when (``ts``, UTC), from where
(``ip``) and the old and new values (``old_json``/``new_json``).

Never put personal content in ``old``/``new`` beyond what the change itself is about, and
never the plaintext of encrypted columns (nicknames are logged as "changed", not as text).

Readers:
* parents get the full row (``AuditEntry``), scoped by ``app.db.scoping.audit_of``;
* a child (child-view, NT5) gets a friendly Vietnamese version (``ChildAuditEntry``)
  without IP addresses or account ids, scoped by ``app.db.scoping.child_view_audit``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditLog, Parent, Policy

# --- writer ---------------------------------------------------------------------------


def record_audit(
    db: Session,
    *,
    actor_type: str,
    actor_id: str | int | None,
    action: str,
    ip: str | None = None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    child_id: int | None = None,
    old: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> AuditLog:
    row = AuditLog(
        actor_type=actor_type,
        actor_id=None if actor_id is None else str(actor_id),
        ip=ip,
        action=action,
        target_type=target_type,
        target_id=None if target_id is None else str(target_id),
        child_id=child_id,
        old_json=None if old is None else json.dumps(old, ensure_ascii=False, sort_keys=True),
        new_json=None if new is None else json.dumps(new, ensure_ascii=False, sort_keys=True),
    )
    db.add(row)
    return row


# --- policy diff ----------------------------------------------------------------------


def _flatten(value: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    """Nested dicts → ``{"quota.weekday_min": 60, ...}``; lists stay whole values."""
    out: dict[str, Any] = {}
    for key, item in value.items():
        path = f"{prefix}{key}"
        if isinstance(item, Mapping):
            out.update(_flatten(item, f"{path}."))
        else:
            out[path] = item
    return out


# Paths whose values never go into the audit log (a hash of the local unlock secret would let
# anyone reading the log try to crack it offline): only "set"/"not set" is recorded.
SECRET_PATHS = frozenset({"local_unlock_hash"})
MASKED_LABEL = "đã đặt"


def policy_changes(
    old_body: Mapping[str, Any], new_body: Mapping[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """F4-4 "giá trị cũ & mới" of a policy change: only the rule paths that differ.

    Returns ``(old_values, new_values)`` keyed by dotted path; a path missing on one side
    maps to ``None``. Bodies hold rules only (strict schema, NT2), so this is safe to log.
    """
    before, after = _flatten(old_body), _flatten(new_body)
    paths = sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))

    def shown(values: Mapping[str, Any], path: str) -> Any:
        value = values.get(path)
        return (MASKED_LABEL if value else None) if path in SECRET_PATHS else value

    return {p: shown(before, p) for p in paths}, {p: shown(after, p) for p in paths}


# --- readers --------------------------------------------------------------------------


class AuditEntry(BaseModel):
    """Full audit row for the parent dashboard (F4-4)."""

    id: int
    ts: datetime
    actor_type: str
    actor_id: str | None
    actor: str
    ip: str | None
    action: str
    target_type: str | None
    target_id: str | None
    child_id: int | None
    old: dict[str, Any] | None
    new: dict[str, Any] | None
    summary: str
    details: list[str]


class ChildAuditEntry(BaseModel):
    """What a child sees in "Nhật ký thay đổi luật" (NT5): no IP, no account ids."""

    id: int
    ts: datetime
    who: str
    action: str
    summary: str
    details: list[str]


ACTOR_SYSTEM = "Ứng dụng"
ACTOR_DEVICE = "Máy tính của em"
ACTOR_PARENT = "Bố mẹ"

CATEGORY_NAMES = {
    "education": "học tập",
    "entertainment": "giải trí",
    "social": "mạng xã hội",
    "games": "trò chơi",
    "age_inappropriate": "không hợp lứa tuổi",
    "uncategorized": "chưa phân loại",
}

_MINUTE_FIELDS = {
    "quota.weekday_min": "Thời gian dùng máy ngày thường",
    "quota.weekend_min": "Thời gian dùng máy cuối tuần",
}
_LIST_FIELDS = {
    "apps.block": ("Thêm app bị chặn", "Bỏ chặn app"),
    "apps.allow": ("Thêm app luôn được dùng", "Bỏ app khỏi danh sách luôn được dùng"),
    "domains.block": ("Thêm trang web bị chặn", "Bỏ chặn trang web"),
    "domains.allow": ("Thêm trang web luôn được vào", "Bỏ trang web khỏi danh sách được vào"),
    "domains.keywords": ("Thêm từ khóa chặn tên miền", "Bỏ từ khóa chặn tên miền"),
    "categories_blocked": ("Chặn thêm nhóm", "Bỏ chặn nhóm"),
}
_SWITCH_FIELDS = {
    "safesearch": "Tìm kiếm an toàn",
    "doh_block": "Chặn đường vòng DNS (DoH)",
}


def _load(raw: str | None) -> dict[str, Any] | None:
    return None if raw is None else json.loads(raw)


def _item_label(item: Any) -> str:
    if isinstance(item, Mapping):
        return str(item.get("name") or item.get("id") or "một app")
    return CATEGORY_NAMES.get(str(item), str(item))


def _list_change(path: str, old: Any, new: Any) -> list[str]:
    added_text, removed_text = _LIST_FIELDS[path]
    before = [_item_label(i) for i in (old or [])]
    after = [_item_label(i) for i in (new or [])]
    added = [i for i in after if i not in before]
    removed = [i for i in before if i not in after]
    lines = []
    if added:
        lines.append(f"{added_text}: {', '.join(added)}.")
    if removed:
        lines.append(f"{removed_text}: {', '.join(removed)}.")
    return lines or ["Chi tiết một luật đã thay đổi."]


def _policy_change_lines(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    """Short sentences for a child (NT5), one per changed rule."""
    lines: list[str] = []
    for path in sorted(new.keys() | old.keys()):
        if path == "version":
            continue
        before, after = old.get(path), new.get(path)
        if path in _MINUTE_FIELDS:
            lines.append(f"{_MINUTE_FIELDS[path]}: {before} → {after} phút.")
        elif path in _LIST_FIELDS:
            lines.extend(_list_change(path, before, after))
        elif path in _SWITCH_FIELDS:
            lines.append(f"{_SWITCH_FIELDS[path]}: {'bật' if after else 'tắt'}.")
        elif path == "schedule":
            lines.append("Lịch giờ được dùng máy đã thay đổi.")
        elif path == "warnings_min":
            mins = ", ".join(str(m) for m in after or [])
            lines.append(f"Nhắc trước khi hết giờ: {mins} phút." if mins else "Bỏ nhắc giờ.")
        elif path == "grace_sec":
            lines.append(f"Thời gian để lưu bài khi hết giờ: {after} giây.")
        elif path == "app_groups":
            lines.append("Nhóm app và giới hạn của nhóm đã thay đổi.")
        elif path == "paused_until":
            lines.append(f"Tạm dừng luật đến {after} (giờ UTC)." if after else "Luật được bật lại.")
        elif path == "local_unlock_hash":
            lines.append("Bố mẹ đã đặt mật khẩu mở khóa tại máy (dùng khi mất mạng lâu ngày).")
        elif path.startswith("offline."):
            lines.append("Luật khi máy không kết nối mạng đã thay đổi.")
        else:
            lines.append("Một luật khác đã thay đổi.")
    return list(dict.fromkeys(lines))  # keep order, drop repeats


def _describe(
    row: AuditLog, old: Mapping[str, Any], new: Mapping[str, Any]
) -> tuple[str, list[str]]:
    """``(summary, details)`` in plain Vietnamese for primary-school children (NT5)."""
    action = row.action
    if action == "policy.create":
        version = new.get("version")
        if not old:
            return "Đặt luật đầu tiên cho em.", []
        changes_old = old.get("changes") or {}
        changes_new = new.get("changes") or {}
        return f"Luật được cập nhật (phiên bản {version}).", _policy_change_lines(
            changes_old, changes_new
        )
    if action == "command.lock_now":
        reason = new.get("reason")
        return "Khóa máy ngay.", [f"Lý do: {reason}"] if reason else []
    if action == "command.add_minutes":
        return f"Cộng thêm {new.get('minutes')} phút dùng máy.", []
    if action == "device.rename":
        return "Đổi tên máy tính.", [f"{old.get('label')} → {new.get('label')}."]
    simple = {
        "seed.parent_create": "Khởi tạo tài khoản phụ huynh mẫu.",
        "seed.child_create": "Khởi tạo hồ sơ mẫu cho em.",
        "child.create": "Tạo hồ sơ cho em.",
        "child.update": "Sửa thông tin hồ sơ của em.",
        "child.delete": "Xóa hồ sơ và dữ liệu.",
        "enroll_code.create": "Tạo mã để kết nối máy tính của em.",
        "device.enroll": "Máy tính đã được kết nối với ứng dụng.",
        "device.revoke": "Gỡ một máy tính khỏi ứng dụng.",
        "device.replace": "Ứng dụng được cài lại, máy cũ đã được gỡ.",
        "device.clock_tamper": "Đồng hồ máy tính bị lệch giờ. Thời gian vẫn được tính đúng.",
        "device.tray_missing": "Biểu tượng của ứng dụng bị tắt, nên ứng dụng tạm dừng hoạt động.",
        "device.uninstall": "Bố mẹ đã nhập mật khẩu để gỡ ứng dụng khỏi máy tính.",
        "device.uninstall_failed": "Có người nhập sai mật khẩu khi gỡ ứng dụng.",
        "command.unlock": "Mở khóa máy.",
        "request.answer": "Bố mẹ đã trả lời yêu cầu của em.",
        "child.purge": "Xóa toàn bộ dữ liệu sử dụng máy của em.",
        "child_view.open": "Mở chế độ xem minh bạch cho em.",
        "child.privacy_consent": "Cập nhật đồng ý điều khoản và mức chia sẻ dữ liệu chi tiết.",
        "parent.privacy_propose": "Ba mẹ đề nghị mở lại mục thống kê chi tiết để cùng xem.",
        "auth.totp_enable": "Bật xác thực 2 yếu tố (TOTP) cho tài khoản phụ huynh.",
        "auth.totp_disable": "Tắt xác thực 2 yếu tố (TOTP) cho tài khoản phụ huynh.",
        "admin.category_upsert": "Cập nhật phân loại tên miền hệ thống.",
        "admin.category_delete": "Xóa tên miền khỏi bảng phân loại hệ thống.",
    }
    return simple.get(action, "Có một thay đổi."), []


def _policy_set_by(db: Session, rows: Iterable[AuditLog]) -> dict[str, str]:
    """``set_by`` frozen in each signed policy: the parent's name *when the rule was set*.

    Keeps the log consistent with the policy the child sees (NT4) even after the parent
    renames themselves. Policies of a purged child are gone → caller falls back."""
    ids = {
        int(r.target_id)
        for r in rows
        if r.action == "policy.create" and r.target_id and r.target_id.isdigit()
    }
    if not ids:
        return {}
    found = db.execute(select(Policy.id, Policy.body_json).where(Policy.id.in_(ids)))
    out: dict[str, str] = {}
    for pid, body_json in found:
        set_by = json.loads(body_json).get("set_by")
        if isinstance(set_by, str) and set_by:
            out[str(pid)] = set_by
    return out


def _parent_names(db: Session, rows: Iterable[AuditLog]) -> dict[str, str]:
    ids = {
        int(r.actor_id)
        for r in rows
        if r.actor_type == "parent" and r.actor_id and r.actor_id.isdigit()
    }
    if not ids:
        return {}
    found = db.execute(select(Parent.id, Parent.display_name).where(Parent.id.in_(ids)))
    return {str(pid): name for pid, name in found}


def _actor_labels(db: Session, rows: list[AuditLog]) -> dict[int, str]:
    """Who did it, as shown to people: policy rows use the name signed into the policy."""
    names, set_by = _parent_names(db, rows), _policy_set_by(db, rows)
    labels: dict[int, str] = {}
    for row in rows:
        if row.actor_type == "parent":
            frozen = set_by.get(row.target_id or "") if row.action == "policy.create" else None
            labels[row.id] = frozen or names.get(row.actor_id or "", ACTOR_PARENT)
        elif row.actor_type == "device":
            labels[row.id] = ACTOR_DEVICE
        else:
            labels[row.id] = ACTOR_SYSTEM
    return labels


def _utc(ts: datetime) -> datetime:
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)


def parent_entries(db: Session, rows: list[AuditLog]) -> list[AuditEntry]:
    labels = _actor_labels(db, rows)
    out = []
    for row in rows:
        old, new = _load(row.old_json), _load(row.new_json)
        summary, details = _describe(row, old or {}, new or {})
        out.append(
            AuditEntry(
                id=row.id,
                ts=_utc(row.ts),
                actor_type=row.actor_type,
                actor_id=row.actor_id,
                actor=labels[row.id],
                ip=row.ip,
                action=row.action,
                target_type=row.target_type,
                target_id=row.target_id,
                child_id=row.child_id,
                old=old,
                new=new,
                summary=summary,
                details=details,
            )
        )
    return out


def child_entries(db: Session, rows: list[AuditLog]) -> list[ChildAuditEntry]:
    labels = _actor_labels(db, rows)
    out = []
    for row in rows:
        summary, details = _describe(row, _load(row.old_json) or {}, _load(row.new_json) or {})
        out.append(
            ChildAuditEntry(
                id=row.id,
                ts=_utc(row.ts),
                who=labels[row.id],
                action=row.action,
                summary=summary,
                details=details,
            )
        )
    return out
