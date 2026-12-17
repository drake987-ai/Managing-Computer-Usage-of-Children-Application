"""Parent login/logout for the dashboard (F5-1, F5-2)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Response, status

from app.api.deps import CurrentWebSession, DbSession
from app.core.ratelimit import login_limiter, rate_limit
from app.core.security import LoginStatus, authenticate_parent
from app.core.websession import (
    clear_session_cookie,
    create_web_session,
    revoke_web_session,
    set_session_cookie,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", dependencies=[Depends(rate_limit(login_limiter))])
def login(
    response: Response,
    db: DbSession,
    email: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=1024)],
) -> dict[str, str]:
    result = authenticate_parent(db, email, password)
    if result.status is LoginStatus.LOCKED:
        db.commit()
        raise HTTPException(
            status.HTTP_423_LOCKED,
            "Tài khoản tạm khóa 15 phút do nhập sai nhiều lần. Vui lòng thử lại sau.",
        )
    if result.status is not LoginStatus.OK or result.parent is None:
        db.commit()  # persist the failure counter
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Email hoặc mật khẩu không đúng.")

    # A fresh id on every login (no session fixation).
    raw_id, row = create_web_session(db, "parent", parent_id=result.parent.id)
    db.commit()
    set_session_cookie(response, raw_id)
    return {"role": row.role, "csrf_token": row.csrf_token}


@router.get("/session")
def session_info(ws: CurrentWebSession) -> dict[str, str]:
    """Role, CSRF token and expiry for the current session (the dashboard puts the token
    into ``hx-headers``)."""
    return {
        "role": ws.role,
        "csrf_token": ws.csrf_token,
        "expires_at": ws.expires_at.isoformat(),
    }


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response, db: DbSession, ws: CurrentWebSession) -> Response:
    revoke_web_session(ws)
    db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    clear_session_cookie(response)
    return response
