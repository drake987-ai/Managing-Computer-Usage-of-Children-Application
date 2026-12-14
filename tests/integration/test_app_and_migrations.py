"""App factory, /healthz and Alembic migrations (D-2)."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from app.core.config import Settings
from app.db.base import Base
from app.db.session import make_engine
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(REPO_ROOT / "server" / "alembic.ini"))
    cfg.attributes["db_url"] = db_url
    return cfg


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'ogk.db').as_posix()}"


def test_upgrade_head_on_empty_db_matches_models(db_url: str) -> None:
    """D-2: `alembic upgrade head` trên DB trống tạo đúng lược đồ như models."""
    command.upgrade(_alembic_config(db_url), "head")
    engine = make_engine(db_url)
    try:
        with engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        assert diff == []
        assert {"parent", "child", "device", "event", "policy"} <= set(
            inspect(engine).get_table_names()
        )
    finally:
        engine.dispose()


def test_downgrade_base_removes_all_tables(db_url: str) -> None:
    """D-2: migration đảo ngược được (downgrade base về DB trống)."""
    cfg = _alembic_config(db_url)
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    engine = make_engine(db_url)
    try:
        assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    finally:
        engine.dispose()


def test_healthz_ok(db_url: str) -> None:
    """D-2: server khởi động và /healthz trả 200 khi DB truy cập được."""
    app = create_app(Settings(env="development", db_url=db_url))
    with TestClient(app) as client:
        resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_no_cdn_docs(db_url: str) -> None:
    """CAM3: không phục vụ trang docs tải asset từ CDN bên ngoài."""
    app = create_app(Settings(env="development", db_url=db_url))
    with TestClient(app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
