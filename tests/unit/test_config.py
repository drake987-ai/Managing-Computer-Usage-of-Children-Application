"""Tests for server settings and secret generation (F5-5, D-003)."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from app.core.config import Settings
from server.scripts import gen_secrets

KEY32 = base64.urlsafe_b64encode(b"k" * 32).decode()


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Ignore the developer's real .env / OGK_* variables."""
    import os

    for name in list(os.environ):
        if name.startswith("OGK_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


def _full_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("OGK_AES_KEY", KEY32)
    monkeypatch.setenv("OGK_HMAC_SECRET", KEY32)
    monkeypatch.setenv("OGK_SESSION_SECRET", KEY32)
    monkeypatch.setenv("OGK_POLICY_SIGNING_KEY_PATH", str(tmp_path / "k.pem"))


def test_development_allows_missing_secrets() -> None:
    """F5-5: môi trường dev chạy được khi chưa có bí mật (không cần hardcode)."""
    s = Settings()
    assert s.env == "development"
    assert s.aes_key is None
    assert s.retention_days == 90


@pytest.mark.parametrize("env", ["test", "production"])
def test_non_development_requires_all_secrets(monkeypatch: pytest.MonkeyPatch, env: str) -> None:
    """F5-5: ngoài dev, thiếu bí mật ⇒ từ chối khởi động và nêu tên biến thiếu."""
    monkeypatch.setenv("OGK_ENV", env)
    monkeypatch.setenv("OGK_AES_KEY", KEY32)
    with pytest.raises(ValidationError) as excinfo:
        Settings()
    message = str(excinfo.value)
    assert "OGK_HMAC_SECRET" in message
    assert "OGK_POLICY_SIGNING_KEY_PATH" in message
    assert "OGK_AES_KEY" not in message.split("bắt buộc")[1]


def test_production_with_all_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """F5-5: đủ bí mật ⇒ khởi tạo được; khóa AES đọc ra đúng 32 byte."""
    monkeypatch.setenv("OGK_ENV", "production")
    _full_env(monkeypatch, tmp_path)
    s = Settings()
    assert s.aes_key_bytes == b"k" * 32


def test_empty_env_values_are_treated_as_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """F5-5: dòng `OGK_AES_KEY=` rỗng (như .env.example) không được coi là có khóa."""
    monkeypatch.setenv("OGK_ENV", "production")
    monkeypatch.setenv("OGK_AES_KEY", "")
    monkeypatch.setenv("OGK_POLICY_SIGNING_KEY_PATH", "")
    with pytest.raises(ValidationError, match="OGK_AES_KEY"):
        Settings()


def test_aes_key_must_be_32_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    """F5-5: khóa AES-GCM sai độ dài bị từ chối."""
    monkeypatch.setenv("OGK_AES_KEY", base64.b64encode(b"short").decode())
    with pytest.raises(ValidationError, match="32 byte"):
        Settings()


def test_secrets_not_exposed_in_repr(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """F5-5: bí mật không lộ ra khi in/log cấu hình."""
    _full_env(monkeypatch, tmp_path)
    assert KEY32 not in repr(Settings())


def test_gen_secrets_creates_env_and_keypair(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """F5-5, D-003: gen_secrets tạo .env hợp lệ + cặp khóa Ed25519 ký/kiểm được."""
    env_path = gen_secrets.generate(tmp_path)
    env_text = env_path.read_text(encoding="utf-8")
    for line in env_text.splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            if value:
                monkeypatch.setenv(key, value)
    monkeypatch.setenv("OGK_ENV", "production")
    s = Settings()
    assert len(s.aes_key_bytes) == 32
    assert s.policy_signing_key_path is not None

    private = serialization.load_pem_private_key(s.policy_signing_key_path.read_bytes(), None)
    assert isinstance(private, Ed25519PrivateKey)
    public = serialization.load_pem_public_key(
        (tmp_path / ".secrets" / gen_secrets.PUBLIC_KEY_NAME).read_bytes()
    )
    public.verify(private.sign(b"policy"), b"policy")  # type: ignore[union-attr]


def test_gen_secrets_refuses_overwrite(tmp_path: Path) -> None:
    """F5-5: không ghi đè bí mật hiện có nếu không có --force."""
    gen_secrets.generate(tmp_path)
    with pytest.raises(FileExistsError):
        gen_secrets.generate(tmp_path)
    assert gen_secrets.main(["--root", str(tmp_path)]) == 1


def test_gen_secrets_produces_distinct_secrets(tmp_path: Path) -> None:
    """F5-5: mỗi lần sinh cho bí mật khác nhau (ngẫu nhiên, không hardcode)."""
    a = gen_secrets.render_env(tmp_path / "k.pem")
    b = gen_secrets.render_env(tmp_path / "k.pem")
    assert a != b
