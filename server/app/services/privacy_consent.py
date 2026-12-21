"""Child terms acceptance, granular privacy preferences & parent open-proposals (NT1/NT2/NT5).

Stored via the existing append-only ``AuditLog`` table (zero schema migration, automatic
two-way audit history visible to both parent and child):
* ``child.privacy_consent`` — child accepts terms and chooses whether optional detailed
  ranking boxes (``share_top_apps``, ``share_top_domains``) are visible.
* ``parent.privacy_propose`` — parent respectfully asks the child to re-enable a hidden
  ranking box (never forces it on without the child's consent).
"""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditLog
from app.services.audit import record_audit

PrivacyField = Literal["share_top_apps", "share_top_domains"]

ACTION_CONSENT = "child.privacy_consent"
ACTION_PROPOSE = "parent.privacy_propose"


class PrivacyConsentOut(BaseModel):
    terms_accepted: bool = False
    share_top_apps: bool = True
    share_top_domains: bool = True
    pending_proposals: list[str] = []


def get_privacy_consent(db: Session, child_id: int) -> PrivacyConsentOut:
    """Reconstruct current consent + pending parent proposals from the child's audit trail."""
    rows = list(
        db.scalars(
            select(AuditLog)
            .where(
                AuditLog.child_id == child_id,
                AuditLog.action.in_((ACTION_CONSENT, ACTION_PROPOSE)),
            )
            .order_by(AuditLog.id.asc())
        )
    )
    terms_accepted = False
    share_top_apps = True
    share_top_domains = True
    proposals: set[str] = set()

    for row in rows:
        if not row.new_json:
            continue
        try:
            payload = json.loads(row.new_json)
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        if row.action == ACTION_CONSENT:
            if "terms_accepted" in payload:
                terms_accepted = bool(payload["terms_accepted"])
            if "share_top_apps" in payload:
                share_top_apps = bool(payload["share_top_apps"])
                if share_top_apps:
                    proposals.discard("share_top_apps")
            if "share_top_domains" in payload:
                share_top_domains = bool(payload["share_top_domains"])
                if share_top_domains:
                    proposals.discard("share_top_domains")
        elif row.action == ACTION_PROPOSE:
            fld = payload.get("field")
            if (fld == "share_top_apps" and not share_top_apps) or (
                fld == "share_top_domains" and not share_top_domains
            ):
                proposals.add(fld)

    return PrivacyConsentOut(
        terms_accepted=terms_accepted,
        share_top_apps=share_top_apps,
        share_top_domains=share_top_domains,
        pending_proposals=sorted(proposals),
    )


def save_child_consent(
    db: Session,
    child_id: int,
    *,
    terms_accepted: bool | None = None,
    share_top_apps: bool | None = None,
    share_top_domains: bool | None = None,
    ip: str | None = None,
) -> PrivacyConsentOut:
    current = get_privacy_consent(db, child_id)
    new_state = {
        "terms_accepted": (
            current.terms_accepted if terms_accepted is None else bool(terms_accepted)
        ),
        "share_top_apps": (
            current.share_top_apps if share_top_apps is None else bool(share_top_apps)
        ),
        "share_top_domains": (
            current.share_top_domains if share_top_domains is None else bool(share_top_domains)
        ),
    }
    record_audit(
        db,
        actor_type="system",
        actor_id=f"child:{child_id}",
        ip=ip,
        action=ACTION_CONSENT,
        target_type="child",
        target_id=child_id,
        child_id=child_id,
        old={
            "terms_accepted": current.terms_accepted,
            "share_top_apps": current.share_top_apps,
            "share_top_domains": current.share_top_domains,
        },
        new=new_state,
    )
    db.flush()
    return get_privacy_consent(db, child_id)


def propose_privacy_open(
    db: Session,
    *,
    parent_id: int,
    child_id: int,
    field: PrivacyField,
    ip: str | None = None,
) -> PrivacyConsentOut:
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent_id,
        ip=ip,
        action=ACTION_PROPOSE,
        target_type="child",
        target_id=child_id,
        child_id=child_id,
        new={"field": field},
    )
    db.flush()
    return get_privacy_consent(db, child_id)
