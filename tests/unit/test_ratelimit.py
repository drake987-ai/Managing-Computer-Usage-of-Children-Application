"""F5-1: per-IP rate limiting (sliding window, in-memory)."""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.core.ratelimit import RateLimiter, rate_limit


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_allows_up_to_limit_then_refuses() -> None:
    """F5-1: quá `limit` lần trong cửa sổ → từ chối kèm retry_after."""
    clock = FakeClock()
    rl = RateLimiter(3, 60, clock=clock)
    assert all(rl.hit("10.0.0.1").allowed for _ in range(3))
    d = rl.hit("10.0.0.1")
    assert not d.allowed and d.retry_after == 60


def test_window_slides() -> None:
    """F5-1: lượt cũ ra khỏi cửa sổ thì được thử lại."""
    clock = FakeClock()
    rl = RateLimiter(2, 60, clock=clock)
    rl.hit("ip")
    clock.t += 30
    rl.hit("ip")
    assert not rl.hit("ip").allowed
    clock.t += 30  # first hit now exactly 60s old → expired
    assert rl.hit("ip").allowed
    assert not rl.hit("ip").allowed


def test_keys_are_independent() -> None:
    """F5-1: giới hạn tính riêng theo từng IP."""
    rl = RateLimiter(1, 60, clock=FakeClock())
    assert rl.hit("a").allowed
    assert not rl.hit("a").allowed
    assert rl.hit("b").allowed


def test_refused_hits_are_not_counted() -> None:
    """F5-1: lượt bị từ chối không kéo dài thời gian chờ."""
    clock = FakeClock()
    rl = RateLimiter(1, 60, clock=clock)
    rl.hit("ip")
    for _ in range(50):
        rl.hit("ip")
    clock.t += 60
    assert rl.hit("ip").allowed


def test_prune_keeps_memory_bounded() -> None:
    """F5-1: số khóa lưu trong bộ nhớ có giới hạn (chống làm đầy bộ nhớ)."""
    clock = FakeClock()
    rl = RateLimiter(1, 10, clock=clock, max_keys=5)
    for i in range(5):
        rl.hit(f"ip{i}")
    clock.t += 11
    rl.hit("new")
    assert len(rl._hits) == 1


def test_invalid_config() -> None:
    """F5-1: cấu hình rate limit vô nghĩa (0 lượt) bị từ chối."""
    with pytest.raises(ValueError):
        RateLimiter(0, 60)


def test_dependency_returns_429_with_retry_after() -> None:
    """F5-1: dependency FastAPI trả 429 + Retry-After khi vượt giới hạn theo IP."""
    rl = RateLimiter(2, 60, clock=FakeClock())
    app = FastAPI()

    @app.post("/login", dependencies=[Depends(rate_limit(rl))])
    def login() -> dict[str, str]:
        return {"ok": "1"}

    client = TestClient(app)
    assert client.post("/login").status_code == 200
    assert client.post("/login").status_code == 200
    r = client.post("/login")
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "60"
