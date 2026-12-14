"""CSRF protection for every state-changing dashboard request (F5-2).

Pure ASGI middleware so that *all* POST/PUT/PATCH/DELETE routes are covered, including ones
added later, without relying on each route remembering a dependency.

A write request passes only if it carries a live session cookie and the session's CSRF
token, either in the ``X-CSRF-Token`` header (HTMX, ``hx-headers``) or in the
``csrf_token`` field of an ``application/x-www-form-urlencoded`` body (plain forms; the body
is buffered and replayed to the route).

Exempt:
* ``/api/v1/*`` — the agent API authenticates with a bearer token, never with cookies, so
  a browser cannot be tricked into sending its credentials.
* the login route — no session exists yet; it checks the ``Origin`` header instead.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qs, urlsplit

from sqlalchemy.orm import Session
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.websession import (
    CSRF_FORM_FIELD,
    CSRF_HEADER,
    SESSION_COOKIE,
    csrf_matches,
    load_web_session,
)

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DEFAULT_EXEMPT_PREFIXES: tuple[str, ...] = ("/api/v1/",)
MAX_FORM_BODY = 1024 * 1024


def _headers(scope: Scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}


def _cookie(headers: dict[str, str], name: str) -> str | None:
    raw = headers.get("cookie")
    if not raw:
        return None
    jar: SimpleCookie = SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return None
    morsel = jar.get(name)
    return morsel.value if morsel else None


def origin_allowed(headers: dict[str, str]) -> bool:
    """Same-origin check: Origin (or Referer) host must equal Host. Absent → allowed
    (non-browser clients); browsers always send Origin on cross-site POST."""
    source = headers.get("origin") or headers.get("referer")
    if not source or source == "null":
        return source != "null"
    return urlsplit(source).netloc.lower() == headers.get("host", "").lower()


def _forbidden(message: str) -> JSONResponse:
    return JSONResponse({"detail": message}, status_code=403)


class CSRFMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        session_factory: Callable[[], Session] | None = None,
        exempt_prefixes: Iterable[str] = DEFAULT_EXEMPT_PREFIXES,
        origin_only_paths: Iterable[str] = ("/auth/login",),
    ) -> None:
        self.app = app
        self._session_factory = session_factory
        self.exempt_prefixes = tuple(exempt_prefixes)
        self.origin_only_paths = frozenset(origin_only_paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in UNSAFE_METHODS:
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        if path.startswith(self.exempt_prefixes):
            await self.app(scope, receive, send)
            return

        headers = _headers(scope)
        if not origin_allowed(headers):
            await _forbidden("Yêu cầu bị từ chối (khác nguồn gốc).")(scope, receive, send)
            return
        if path in self.origin_only_paths:
            await self.app(scope, receive, send)
            return

        presented = headers.get(CSRF_HEADER.lower())
        body_messages: list[Message] = []
        if presented is None and headers.get("content-type", "").startswith(
            "application/x-www-form-urlencoded"
        ):
            body, body_messages = await self._read_body(receive)
            if body is None:
                await JSONResponse({"detail": "Dữ liệu quá lớn."}, status_code=413)(
                    scope, receive, send
                )
                return
            values = parse_qs(body.decode("utf-8", "replace")).get(CSRF_FORM_FIELD)
            presented = values[0] if values else None

        if not self._token_valid(scope, headers, presented):
            await _forbidden("Thiếu hoặc sai mã CSRF. Hãy tải lại trang.")(scope, receive, send)
            return

        if body_messages:
            receive = _replay(body_messages, receive)
        await self.app(scope, receive, send)

    def _token_valid(self, scope: Scope, headers: dict[str, str], presented: str | None) -> bool:
        raw_id = _cookie(headers, SESSION_COOKIE)
        if not raw_id or not presented:
            return False
        factory = self._session_factory or _app_session_factory(scope)
        with factory() as db:
            row = load_web_session(db, raw_id)
            return row is not None and csrf_matches(row, presented)

    @staticmethod
    async def _read_body(receive: Receive) -> tuple[bytes | None, list[Message]]:
        chunks: list[bytes] = []
        messages: list[Message] = []
        size = 0
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > MAX_FORM_BODY:
                return None, messages
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks), messages


def _app_session_factory(scope: Scope) -> Callable[[], Session]:
    app: Any = scope["app"]
    return app.state.session_factory


def _replay(messages: list[Message], receive: Receive) -> Receive:
    pending = list(messages)

    async def replay() -> Message:
        if pending:
            return pending.pop(0)
        return await receive()

    return replay
