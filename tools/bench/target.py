"""What is measured: the lab agent or the installed service (no server code imported here)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx


@dataclass
class Target:
    """What the measurements need, whether it is the lab or the installed service."""

    pid: int
    dns: tuple[str, int]
    upstream: tuple[str, int]
    data_dir: Path
    web: httpx.Client | None  # logged in as the parent
    child_id: int | None


def log_in(web: httpx.Client, email: str, password: str) -> None:
    r = web.post("/auth/login", data={"email": email, "password": password})
    if r.status_code != 200:
        raise SystemExit(f"Không đăng nhập được dashboard (HTTP {r.status_code}).")
    web.headers["X-CSRF-Token"] = r.json()["csrf_token"]
