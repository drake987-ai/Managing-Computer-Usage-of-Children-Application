"""Server data model (ARCHITECTURE §2): 1 parent : n children : m devices (F4-1).

Every column here must be listed in docs/PRIVACY.md with purpose, retention and audience
(F3-5, NT2). Do not add columns without updating that file in the same commit.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UTCDateTime, utcnow

# F3-1: the only allowed event types.
EVENT_TYPES: tuple[str, ...] = (
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
)
AGE_BANDS: tuple[str, ...] = ("6-11", "12-15", "16-17")
REQUEST_KINDS: tuple[str, ...] = ("more_time", "wrong_block")
REQUEST_STATUSES: tuple[str, ...] = ("pending", "approved", "denied")
REASON_CODES: tuple[str, ...] = ("homework", "almost_done", "wrong_block", "other")  # D-007
COMMAND_TYPES: tuple[str, ...] = (
    "lock_now",
    "unlock",
    "add_minutes",
    "purge_data",
    "policy_updated",
    "request_answered",
)
ACTOR_TYPES: tuple[str, ...] = ("parent", "device", "system")
SESSION_ROLES: tuple[str, ...] = ("parent", "child_view")
CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "age_inappropriate",
    "uncategorized",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    quoted = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({quoted})"


def _uuid() -> str:
    return str(uuid.uuid4())


class Parent(Base):
    __tablename__ = "parent"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    display_name: Mapped[str] = mapped_column(String(64))
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    children: Mapped[list[Child]] = relationship(
        back_populates="parent", cascade="all, delete-orphan", passive_deletes=True
    )


class Child(Base):
    __tablename__ = "child"
    __table_args__ = (CheckConstraint(_in("age_band", AGE_BANDS), name="age_band"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parent.id", ondelete="CASCADE"), index=True)
    nickname_enc: Mapped[bytes] = mapped_column(LargeBinary)  # AES-GCM (F5-5)
    age_band: Mapped[str] = mapped_column(String(8))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    parent: Mapped[Parent] = relationship(back_populates="children")
    devices: Mapped[list[Device]] = relationship(
        back_populates="child", cascade="all, delete-orphan", passive_deletes=True
    )
    policies: Mapped[list[Policy]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Policy.version",
    )


class Device(Base):
    __tablename__ = "device"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    child_id: Mapped[int] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), index=True)
    label: Mapped[str] = mapped_column(String(64))
    fingerprint_hash: Mapped[str] = mapped_column(String(64))
    refresh_hash: Mapped[str | None] = mapped_column(String(64))
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_policy_version: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    child: Mapped[Child] = relationship(back_populates="devices")


class EnrollCode(Base):
    __tablename__ = "enroll_code"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parent.id", ondelete="CASCADE"), index=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class TokenRevocation(Base):
    __tablename__ = "token_revocation"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    revoked_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Policy(Base):
    """Immutable: editing a policy creates a new row with a higher version (F4-3)."""

    __tablename__ = "policy"
    __table_args__ = (
        UniqueConstraint("child_id", "version"),
        CheckConstraint("version >= 1", name="version_positive"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    body_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(String(128))
    created_by: Mapped[int | None] = mapped_column(ForeignKey("parent.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    child: Mapped[Child] = relationship(back_populates="policies")


class Event(Base):
    """Exactly the F3-1 fields plus the technical idempotency key (P-4)."""

    __tablename__ = "event"
    __table_args__ = (
        UniqueConstraint("device_id", "idempotency_key"),
        CheckConstraint(_in("type", EVENT_TYPES), name="type"),
        CheckConstraint("duration_sec >= 0", name="duration_non_negative"),
        Index("ix_event_child_ts", "child_id", "ts"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    child_id: Mapped[int] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(253))  # app name or registrable domain, never URL
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policy.id", ondelete="SET NULL"))
    idempotency_key: Mapped[str] = mapped_column(String(36))


class ChildRequest(Base):
    __tablename__ = "child_request"
    __table_args__ = (
        CheckConstraint(_in("kind", REQUEST_KINDS), name="kind"),
        CheckConstraint(_in("status", REQUEST_STATUSES), name="status"),
        CheckConstraint(
            f"reason_code IS NULL OR {_in('reason_code', REASON_CODES)}", name="reason"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(16))
    subject: Mapped[str | None] = mapped_column(String(253))
    reason_code: Mapped[str | None] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    response: Mapped[str | None] = mapped_column(String(280))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    responded_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class Command(Base):
    __tablename__ = "command"
    __table_args__ = (CheckConstraint(_in("type", COMMAND_TYPES), name="type"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    args_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    acked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class AuditLog(Base):
    """Who changed what, when, from where (F4-4). Children can read their own (NT5)."""

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(_in("actor_type", ACTOR_TYPES), name="actor_type"),
        Index("ix_audit_log_child_ts", "child_id", "ts"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str | None] = mapped_column(String(36))
    ip: Mapped[str | None] = mapped_column(String(45))
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(36))
    old_json: Mapped[str | None] = mapped_column(Text)
    new_json: Mapped[str | None] = mapped_column(Text)
    # Not a FK: the audit entry about purging a child must survive that purge.
    child_id: Mapped[int | None] = mapped_column(Integer)


class WebSession(Base):
    """Server-side dashboard session (F5-2): only the hash of the cookie value is stored."""

    __tablename__ = "web_session"
    __table_args__ = (
        CheckConstraint(_in("role", SESSION_ROLES), name="role"),
        CheckConstraint(
            "(role = 'parent' AND parent_id IS NOT NULL) OR "
            "(role = 'child_view' AND child_id IS NOT NULL)",
            name="owner",
        ),
    )

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), index=True
    )
    child_id: Mapped[int | None] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"))
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class ChildViewLink(Base):
    """One-time link the tray opens for the child-view web page (D-009, NT5).

    Only the SHA-256 of the random token is stored; the link lasts 5 minutes and works once.
    """

    __tablename__ = "child_view_link"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Category(Base):
    """Domain → category lookup (F2-4). Contains no personal data."""

    __tablename__ = "category"
    __table_args__ = (CheckConstraint(_in("category", CATEGORIES), name="category"),)

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    category: Mapped[str] = mapped_column(String(24))
    source: Mapped[str] = mapped_column(String(32), default="manual")
