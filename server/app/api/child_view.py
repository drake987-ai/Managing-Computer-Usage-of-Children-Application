"""Child-view API (read-only, one child — D-009, NT5, F5-6).

The child id comes only from the server-side ``child_view`` session; nothing in the
request can point at another child. P4-T10 builds the friendly HTML pages on top.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import ChildViewPrincipal, DbSession
from app.api.pagination import Page, PageNo, PageSize, paginate
from app.db import scoping
from app.services.audit import ChildAuditEntry, child_entries

router = APIRouter(prefix="/child", tags=["child-view"])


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
