"""Admin system API: manage the 6-group domain category catalog (F5-6, D-013, F2-4).

Admins can maintain global domain categories without gaining access to any other family's
children, devices or events (strict role separation).
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from app.api.deps import AdminPrincipal, DbSession
from app.api.pagination import Page, PageNo, PageSize, paginate
from app.core.domains import normalize_host, registrable_domain
from app.core.ratelimit import client_ip
from app.db.models import Category
from app.services.audit import record_audit
from app.services.categories import is_reserved

router = APIRouter(prefix="/admin", tags=["admin"])

CategoryName = Literal[
    "education", "entertainment", "social", "games", "age_inappropriate", "uncategorized"
]


class CategoryOut(BaseModel):
    domain: str
    category: str
    source: str


class CategoryUpsertIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(min_length=3, max_length=253)
    category: CategoryName

    @field_validator("domain")
    @classmethod
    def _clean_domain(cls, v: str) -> str:
        host = normalize_host(v)
        if host is None or registrable_domain(host) != host:
            raise ValueError("Chỉ nhận tên miền cấp hai hợp lệ (vd: vio.edu.vn), không nhận URL.")
        return host


@router.get("/categories")
def list_categories(
    _admin: AdminPrincipal,
    db: DbSession,
    q: str | None = None,
    category: CategoryName | None = None,
    page: PageNo = 1,
    page_size: PageSize = 50,
) -> Page[CategoryOut]:
    stmt = select(Category).order_by(Category.domain)
    if category is not None:
        stmt = stmt.where(Category.category == category)
    if q and q.strip():
        needle = q.strip().lower()
        stmt = stmt.where(Category.domain.contains(needle))
    rows, total = paginate(db, stmt, page, page_size)
    return Page[CategoryOut](
        items=[CategoryOut(domain=r.domain, category=r.category, source=r.source) for r in rows],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.post("/categories", status_code=status.HTTP_200_OK)
def upsert_category(
    body: CategoryUpsertIn,
    request: Request,
    admin: AdminPrincipal,
    db: DbSession,
) -> CategoryOut:
    """Create or update a domain classification entry (F2-4, F2-9)."""
    if body.category == "age_inappropriate" and not is_reserved(body.domain):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            ("Nhóm không phù hợp lứa tuổi chỉ dùng tên miền mô phỏng (.test/.example/.invalid)."),
        )
    source = "simulated" if is_reserved(body.domain) else "manual"
    existing = db.get(Category, body.domain)
    old = None
    if existing is None:
        row = Category(domain=body.domain, category=body.category, source=source)
        db.add(row)
    else:
        old = {"category": existing.category, "source": existing.source}
        existing.category = body.category
        existing.source = source
        row = existing
    record_audit(
        db,
        actor_type="parent",
        actor_id=admin.parent_id,
        ip=client_ip(request),
        action="admin.category_upsert",
        target_type="category",
        target_id=body.domain,
        old=old,
        new={"category": body.category, "source": source},
    )
    db.commit()
    return CategoryOut(domain=row.domain, category=row.category, source=row.source)


@router.delete("/categories/{domain}", status_code=status.HTTP_204_NO_CONTENT)
def delete_category(
    domain: str,
    request: Request,
    admin: AdminPrincipal,
    db: DbSession,
) -> Response:
    host = normalize_host(domain)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tên miền.")
    row = db.get(Category, host)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tên miền.")
    record_audit(
        db,
        actor_type="parent",
        actor_id=admin.parent_id,
        ip=client_ip(request),
        action="admin.category_delete",
        target_type="category",
        target_id=host,
        old={"category": row.category, "source": row.source},
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
