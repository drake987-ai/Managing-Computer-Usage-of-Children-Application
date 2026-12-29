"""The 1-click demo must work on a computer that has never run the project."""

from __future__ import annotations

from tools.acceptance import ROOT

SCRIPT = (ROOT / "demo" / "start_demo.ps1").read_text(encoding="utf-8")


def test_demo_uses_one_database_in_the_repo_root() -> None:
    """D-1: migration chạy ở thư mục gốc như seed và server, không tạo server/ogk_server.db."""
    assert '-m alembic -c "server\\alembic.ini" upgrade head' in SCRIPT
    assert "Push-Location $ServerDir" not in SCRIPT


def test_demo_turns_the_web_filter_on() -> None:
    """F2-3: agent demo nhận DNS gốc của máy; thiếu DNS gốc thì bộ lọc tắt nên phải cảnh báo."""
    agent = next(line for line in SCRIPT.splitlines() if "$AgentCmd = " in line)
    assert "OGK_DNS_UPSTREAM = '$UpstreamDns'" in agent
    assert SCRIPT.index("$UpstreamDns = Get-UpstreamDns") < SCRIPT.index("$AgentCmd = ")
    assert "Write-Warning" in SCRIPT
    assert "nslookup -port" not in SCRIPT  # Windows' nslookup ignores -port and asks port 53
