"""Shared FastAPI dependencies: DB session, current dashboard session and roles (F5-2, F5-6).

Roles (F5-6):
* ``parent``     — reads/edits only their own family, through ``app.db.scoping``.
* ``child-view`` — read-only, one child (session role ``child_view``, D-009, NT5).
* ``admin``      — a parent whose email is in ``OGK_ADMIN_EMAILS`` (D-013); adds system
  operations (e.g. domain categories) but **no** access to other families' data.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.websession import SESSION_COOKIE, load_web_session
from app.db.models import Parent, WebSession


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as db:
        yield db


DbSession = Annotated[Session, Depends(get_db)]


def current_web_session(
    db: DbSession,
    session_cookie: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> WebSession:
    row = load_web_session(db, session_cookie)
    if row is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")
    return row


CurrentWebSession = Annotated[WebSession, Depends(current_web_session)]


@dataclass(frozen=True)
class Principal:
    """Who is calling, derived only from the server-side session (never from the request)."""

    role: str  # "parent" | "child_view"
    parent_id: int | None = None
    child_id: int | None = None
    is_admin: bool = False


def current_principal(request: Request, db: DbSession, ws: CurrentWebSession) -> Principal:
    if ws.role == "parent" and ws.parent_id is not None:
        parent = db.get(Parent, ws.parent_id)
        if parent is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")
        admins: frozenset[str] = request.app.state.settings.admin_email_set
        return Principal("parent", parent_id=parent.id, is_admin=parent.email.lower() in admins)
    if ws.role == "child_view" and ws.child_id is not None:
        return Principal("child_view", child_id=ws.child_id)
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]


def _forbidden() -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, "Bạn không có quyền làm việc này.")


def require_parent(principal: CurrentPrincipal) -> Principal:
    if principal.role != "parent" or principal.parent_id is None:
        raise _forbidden()
    return principal


def require_child_view(principal: CurrentPrincipal) -> Principal:
    if principal.role != "child_view" or principal.child_id is None:
        raise _forbidden()
    return principal


def require_admin(principal: CurrentPrincipal) -> Principal:
    if principal.role != "parent" or not principal.is_admin:
        raise _forbidden()
    return principal


ParentPrincipal = Annotated[Principal, Depends(require_parent)]
ChildViewPrincipal = Annotated[Principal, Depends(require_child_view)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]
