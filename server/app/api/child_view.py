"""Child-view API (read-only, one child — D-009, NT5, F5-6).

The child id comes only from the server-side ``child_view`` session; nothing in the
request can point at another child.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict

from app.api.deps import ChildViewPrincipal, DbSession
from app.api.pagination import Page, PageNo, PageSize, paginate
from app.core.crypto import NICKNAME, FieldCipher
from app.db import scoping
from app.services.audit import ChildAuditEntry, child_entries
from app.services.privacy_consent import PrivacyConsentOut, get_privacy_consent, save_child_consent
from app.services.reports import ChildReportOut, build_child_report

router = APIRouter(prefix="/child", tags=["child-view"])


def _cipher(request: Request) -> FieldCipher:
    return FieldCipher.from_settings(request.app.state.settings)


Cipher = Annotated[FieldCipher, Depends(_cipher)]


@router.get("/me")
def child_profile(p: ChildViewPrincipal, db: DbSession, cipher: Cipher) -> dict[str, object]:
    """Return the child's own nickname and age band (no parent email or IP)."""
    assert p.child_id is not None
    child = scoping.child_view_child(db, p.child_id)
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy.")
    return {
        "child_id": child.id,
        "nickname": cipher.decrypt(child.nickname_enc, NICKNAME),
        "age_band": child.age_band,
    }


@router.get("/report")
def get_child_report(
    p: ChildViewPrincipal,
    db: DbSession,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> ChildReportOut:
    """NT5: child sees the exact same usage report as the parent."""
    assert p.child_id is not None
    return build_child_report(db, p.child_id, days=days)


@router.get("/audit")
def list_child_audit(
    p: ChildViewPrincipal, db: DbSession, page: PageNo = 1, page_size: PageSize = 50
) -> Page[ChildAuditEntry]:
    """NT5/F4-4: "Nhật ký thay đổi luật" — what changed, when and by whom, in plain words.

    No IP addresses or account ids: a child only needs to know what changed and who did it."""
    assert p.child_id is not None
    rows, total = paginate(db, scoping.child_view_audit(p.child_id), page, page_size)
    return Page[ChildAuditEntry](
        items=child_entries(db, rows), page=page, page_size=page_size, total=total
    )


class ChildPrivacyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    terms_accepted: bool | None = None
    share_top_apps: bool | None = None
    share_top_domains: bool | None = None


@router.get("/privacy")
def get_my_privacy(p: ChildViewPrincipal, db: DbSession) -> PrivacyConsentOut:
    """Return the child's current terms acceptance & optional ranking visibility settings."""
    assert p.child_id is not None
    return get_privacy_consent(db, p.child_id)


@router.put("/privacy")
def update_my_privacy(
    body: ChildPrivacyIn,
    p: ChildViewPrincipal,
    db: DbSession,
) -> PrivacyConsentOut:
    """Let the child accept Terms & toggle optional Top Apps / Top Domains visibility."""
    assert p.child_id is not None
    res = save_child_consent(
        db,
        p.child_id,
        terms_accepted=body.terms_accepted,
        share_top_apps=body.share_top_apps,
        share_top_domains=body.share_top_domains,
    )
    db.commit()
    return res
