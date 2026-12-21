"""HTTP security headers and Cache-Control middleware (OWASP hardening + static caching).

Pure ASGI middleware so every route — HTML, JSON API, static files and error responses —
gets consistent security headers without needing per-route boilerplate.
"""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Strict CSP: no external CDNs (CAM3), no inline scripts (XSS defense), no framing.
# Inline styles remain allowed because small layout helpers live in Jinja templates.
CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

STATIC_CACHE_CONTROL = b"public, max-age=3600"
API_CACHE_CONTROL = b"no-store"

_BASE_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"content-security-policy", CSP_HEADER.encode("ascii")),
)
_HSTS_HEADER = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")


class SecurityHeadersMiddleware:
    """Attach standard security headers and appropriate Cache-Control to every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        is_https = scope.get("scheme") == "https"
        is_static = path.startswith("/static/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}

                for key, val in _BASE_HEADERS:
                    if key not in present:
                        headers.append((key, val))
                if is_https and b"strict-transport-security" not in present:
                    headers.append(_HSTS_HEADER)
                if b"cache-control" not in present:
                    headers.append(
                        (b"cache-control", STATIC_CACHE_CONTROL if is_static else API_CACHE_CONTROL)
                    )
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
