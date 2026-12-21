"""FastAPI application factory."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.api import admin, agent_v1, auth, child_view, dashboard, parent
from app.core.config import Settings, get_settings
from app.core.csrf import CSRFMiddleware
from app.core.device_tokens import TokenError
from app.core.security_headers import SecurityHeadersMiddleware
from app.db.session import make_engine, make_session_factory
from app.services import retention
from app.services.commands import CommandBus

APP_VERSION = "0.1.0"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. Settings are validated here, so missing secrets fail fast (F5-5)."""
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_engine(settings.db_url)
        app.state.engine = engine
        app.state.session_factory = make_session_factory(engine)
        # F3-4: delete data past OGK_RETENTION_DAYS at startup, then daily.
        retention_task = asyncio.create_task(
            retention.retention_loop(app.state.session_factory, settings.retention_days)
        )
        try:
            yield
        finally:
            await retention.stop(retention_task)
            engine.dispose()

    app = FastAPI(
        title="OpenGuard Kids Server",
        version=APP_VERSION,
        lifespan=lifespan,
        # No interactive docs outside development: they load assets from a CDN (CAM3).
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.env == "development" else None,
    )
    app.state.settings = settings
    app.state.command_bus = CommandBus()
    # Security headers + static Cache-Control on every HTTP response.
    app.add_middleware(SecurityHeadersMiddleware)
    # CSRF on every POST/PUT/PATCH/DELETE outside the bearer-token agent API (F5-2).
    app.add_middleware(CSRFMiddleware)
    app.include_router(auth.router)
    app.include_router(parent.router)
    app.include_router(admin.router)
    app.include_router(child_view.router)
    app.include_router(agent_v1.router)
    app.include_router(dashboard.router)
    if dashboard.STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(dashboard.STATIC_DIR)), name="static")

    @app.exception_handler(TokenError)
    async def _token_error(request: Request, exc: TokenError) -> JSONResponse:
        return agent_v1.token_error_response(exc)

    @app.get("/healthz", include_in_schema=False)
    def healthz(request: Request) -> JSONResponse:
        try:
            with request.app.state.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "error", "db": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ok", "version": APP_VERSION, "db": "ok"})

    return app
