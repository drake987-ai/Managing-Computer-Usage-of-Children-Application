"""Server-rendered Jinja2 entry pages for Web Dashboard and Child-View (no external CDN)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Cookie, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.api.deps import DbSession
from app.core.ratelimit import client_ip
from app.core.websession import SESSION_COOKIE, load_web_session, set_session_cookie
from app.services.child_view_link import redeem_link

DASHBOARD_DIR = Path(__file__).resolve().parents[3] / "dashboard"
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
router = APIRouter(tags=["dashboard"])


def _current_session(db: DbSession, session_cookie: str | None):
    return load_web_session(db, session_cookie)


@router.get("/", include_in_schema=False)
def root_redirect(
    db: DbSession,
    session_cookie: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> RedirectResponse:
    ws = _current_session(db, session_cookie)
    if ws is not None:
        target = "/child-view" if ws.role == "child_view" else "/dashboard"
        return RedirectResponse(url=target, status_code=302)
    return RedirectResponse(url="/login", status_code=302)


@router.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(
    request: Request,
    db: DbSession,
    session_cookie: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> Response:
    ws = _current_session(db, session_cookie)
    if ws is not None:
        target = "/child-view" if ws.role == "child_view" else "/dashboard"
        return RedirectResponse(url=target, status_code=302)
    link_expired = request.query_params.get("link") == "expired"
    return templates.TemplateResponse(request, "login.html", {"link_expired": link_expired})


# Never let the one-time token leak through the Referer header, a proxy cache or history reuse.
_LINK_HEADERS = {"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


@router.get("/cv/{token}", include_in_schema=False)
def redeem_child_view_link(token: str, request: Request, db: DbSession) -> RedirectResponse:
    """D-009: the tray's one-time "Xem cả tuần" link → read-only child-view session (NT5).
    A bad, expired or used link sends the child to a page that says so in plain words."""
    redeemed = redeem_link(db, token, ip=client_ip(request))
    if redeemed is None:
        return RedirectResponse(url="/login?link=expired", status_code=302, headers=_LINK_HEADERS)
    raw_session, _row = redeemed
    db.commit()
    response = RedirectResponse(url="/child-view", status_code=302, headers=_LINK_HEADERS)
    set_session_cookie(response, raw_session)
    return response


@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page(
    request: Request,
    db: DbSession,
    session_cookie: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> Response:
    ws = _current_session(db, session_cookie)
    if ws is None:
        return RedirectResponse(url="/login", status_code=302)
    if ws.role == "child_view":
        return RedirectResponse(url="/child-view", status_code=302)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {"csrf_token": ws.csrf_token},
    )


@router.get("/child-view", response_class=HTMLResponse, include_in_schema=False)
def child_view_page(
    request: Request,
    db: DbSession,
    session_cookie: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> Response:
    ws = _current_session(db, session_cookie)
    if ws is None:
        return RedirectResponse(url="/login", status_code=302)
    if ws.role != "child_view":
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse(
        request,
        "child_view.html",
        {"csrf_token": ws.csrf_token},
    )
