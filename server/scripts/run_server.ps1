# Run OGK-Server over HTTPS (TLS 1.2+, F5-3) from the repo root.
# Prerequisites (once): gen_secrets.py, alembic upgrade head, make_lab_ca.py --update-env.
# Usage:  powershell -ExecutionPolicy Bypass -File server\scripts\run_server.ps1 [-Python C:\venvs\ogk-server\Scripts\python.exe]
param(
    [string]$Python = "C:\venvs\ogk-server\Scripts\python.exe"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")

if (-not (Test-Path $Python)) {
    Write-Error "Không tìm thấy Python của venv: $Python (xem README mục cài đặt)."
    exit 1
}
if (-not (Test-Path (Join-Path $RepoRoot ".env"))) {
    Write-Error "Chưa có .env — chạy: $Python server\scripts\gen_secrets.py"
    exit 1
}

Push-Location $RepoRoot
try {
    & $Python (Join-Path $RepoRoot "server\scripts\run_server.py")
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
