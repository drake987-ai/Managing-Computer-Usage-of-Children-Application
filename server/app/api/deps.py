"""Shared FastAPI dependencies: DB session and the current dashboard session (F5-2)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.websession import SESSION_COOKIE, load_web_session
from app.db.models import WebSession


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
