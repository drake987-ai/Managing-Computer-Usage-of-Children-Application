<#
.SYNOPSIS
  Khoi chay tron bo demo OpenGuard Kids trong 1 buoc (Server HTTPS + Agent + Tray UI + Dashboard).
.DESCRIPTION
  Chay an toan o che do dev/demo (KHONG can quyen Admin, KHONG doi DNS card mang, KHONG cai Windows Service).
  Du lieu agent demo duoc tach rieng trong demo\.runtime\agent_data (da gitignore).
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File demo\start_demo.ps1
  powershell -ExecutionPolicy Bypass -File demo\start_demo.ps1 -ServerPython C:\venvs\ogk-server\Scripts\python.exe -AgentPython D:\venvs\ogk-agent\Scripts\python.exe
#>
param(
    [string]$ServerPython = "",
    [string]$AgentPython = "",
    [string]$DemoPassword = "",
    [string]$DnsUpstream = "8.8.8.8",
    [switch]$NoBrowser,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$AgentSrc = Join-Path $RepoRoot "agent\src"
$ServerDir = Join-Path $RepoRoot "server"
$RuntimeDir = Join-Path $PSScriptRoot ".runtime"
$AgentDataDir = Join-Path $RuntimeDir "agent_data"
$CaCertPath = Join-Path $RepoRoot ".secrets\tls\ca.pem"
$ServerUrl = "https://127.0.0.1:8443"

function Resolve-Python([string]$Explicit, [string[]]$Candidates, [string]$Label) {
    if ($Explicit) {
        if (Test-Path $Explicit) { return $Explicit }
        throw "Khong tim thay $Label tai: $Explicit"
    }
    foreach ($c in $Candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    throw "Khong tim thay $Label. Hay truyen -ServerPython / -AgentPython hoac cai venv theo README."
}

$ServerPy = Resolve-Python $ServerPython @(
    $env:OGK_SERVER_PYTHON,
    "C:\venvs\ogk-server\Scripts\python.exe",
    (Join-Path $RepoRoot ".venv-server\Scripts\python.exe"),
    (Join-Path $RepoRoot ".venv\Scripts\python.exe")
) "Python venv cua Server"

$AgentPy = Resolve-Python $AgentPython @(
    $env:OGK_AGENT_PYTHON,
    "D:\venvs\ogk-agent\Scripts\python.exe",
    "C:\venvs\ogk-agent\Scripts\python.exe",
    (Join-Path $RepoRoot ".venv-agent\Scripts\python.exe")
) "Python venv cua Agent"

if (-not $DemoPassword) {
    if ($env:OGK_SEED_PASSWORD) {
        $DemoPassword = $env:OGK_SEED_PASSWORD
    } else {
        # Sinh mat khau ngau nhien cho phien demo (khong hardcode mat khau trong repo - F5-5)
        $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $bytes = New-Object byte[] 14
        $rng.GetBytes($bytes)
        $DemoPassword = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  OpenGuard Kids - Khoi chay Demo 1-Click (An toan / No-Admin)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Repo       : $RepoRoot"
Write-Host "Server Py  : $ServerPy"
Write-Host "Agent Py   : $AgentPy"
Write-Host "Agent Data : $AgentDataDir"
Write-Host ""

if ($DryRun) {
    Write-Host "[DryRun] Kiem tra moi truong thanh cong. Khong khoi chay tien trinh." -ForegroundColor Green
    exit 0
}

Push-Location $RepoRoot
try {
    # 1. Tao .env, khoa ky Ed25519 va chung chi TLS lab neu chua co
    if (-not (Test-Path (Join-Path $RepoRoot ".env"))) {
        Write-Host "[1/6] Tao file .env va khoa bi mat (.secrets/)..." -ForegroundColor Yellow
        & $ServerPy (Join-Path $RepoRoot "server\scripts\gen_secrets.py")
        if ($LASTEXITCODE -ne 0) { throw "gen_secrets.py that bai" }
    } else {
        Write-Host "[1/6] Da co .env - bo qua gen_secrets." -ForegroundColor DarkGray
    }

    if (-not (Test-Path $CaCertPath)) {
        Write-Host "[2/6] Tao chung chi TLS lab (.secrets/tls/)..." -ForegroundColor Yellow
        & $ServerPy (Join-Path $RepoRoot "server\scripts\make_lab_ca.py") --update-env
        if ($LASTEXITCODE -ne 0) { throw "make_lab_ca.py that bai" }
    } else {
        Write-Host "[2/6] Da co chung chi TLS lab (.secrets/tls/ca.pem)." -ForegroundColor DarkGray
    }

    # Lay CA SPKI pin tu ca.pem
    $CaPin = & $ServerPy -c "import sys; from pathlib import Path; sys.path.insert(0, r'$ServerDir'); from app.core.tls import load_certificate, spki_pin; print(spki_pin(load_certificate(Path(r'$CaCertPath'))))"
    $CaPin = ($CaPin | Select-Object -Last 1).Trim()
    if (-not $CaPin) { throw "Khong doc duoc CA SPKI pin tu $CaCertPath" }

    # 3. Migration DB + Seed du lieu demo & lay ma ghep doi 8 ky tu
    Write-Host "[3/6] Cap nhat CSDL (alembic) va seed du lieu demo..." -ForegroundColor Yellow
    # Chay o goc repo de OGK_DB_URL tuong doi tro toi cung mot file CSDL voi seed.py va server
    & $ServerPy -m alembic -c (Join-Path $ServerDir "alembic.ini") upgrade head
    if ($LASTEXITCODE -ne 0) { throw "alembic upgrade head that bai" }

    $SeedOut = & $ServerPy (Join-Path $RepoRoot "server\scripts\seed.py") --password $DemoPassword 2>&1
    if ($LASTEXITCODE -ne 0) {
        $SeedOut | ForEach-Object { Write-Host $_ }
        throw "seed.py that bai"
    }
    $SeedText = ($SeedOut | Out-String)
    $EnrollCode = ""
    if ($SeedText -match "\b([A-Z2-9]{8})\b") {
        $EnrollCode = $Matches[1]
    }
    if (-not $EnrollCode) {
        Write-Host $SeedText
        throw "Khong trich xuat duoc ma ghep doi 8 ky tu tu seed.py"
    }

    # 4. Khoi chay HTTPS Server o cua so rieng
    Write-Host "[4/6] Khoi chay OGK-Server ($ServerUrl)..." -ForegroundColor Yellow
    $ServerCmd = "Set-Location '$RepoRoot'; `$Host.UI.RawUI.WindowTitle = 'OGK-Server (HTTPS :8443)'; & '$ServerPy' 'server\scripts\run_server.py'"
    Start-Process powershell -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $ServerCmd

    # Doi server san sang (/healthz) - xu ly loi trong Python de PowerShell 5.1 khong dung som
    $ready = $false
    $probePy = "import ssl, urllib.request`ntry:`n ctx = ssl.create_default_context(cafile=r'$CaCertPath')`n r = urllib.request.urlopen('$ServerUrl/healthz', context=ctx, timeout=2)`n print(r.status)`nexcept Exception:`n print(0)"
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 700
        $probe = & $ServerPy -c $probePy
        if ($probe -and ($probe | Select-Object -Last 1).Trim() -eq "200") {
            $ready = $true
            break
        }
    }
    if (-not $ready) {
        throw "Server chua san sang sau 20 giay. Kiem tra cua so OGK-Server."
    }
    Write-Host "      Server da san sang tai $ServerUrl" -ForegroundColor Green

    # 5. Ghep doi Agent vao thu muc demo\.runtime\agent_data (khong can Admin)
    Write-Host "[5/6] Ghep doi Agent demo (ma: $EnrollCode)..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $AgentDataDir | Out-Null
    $prevDataDir = $env:OGK_AGENT_DATA_DIR
    $prevPyPath = $env:PYTHONPATH
    try {
        $env:OGK_AGENT_DATA_DIR = $AgentDataDir
        $env:PYTHONPATH = $AgentSrc
        & $AgentPy -m service enroll --server $ServerUrl --code $EnrollCode --ca-cert $CaCertPath --pin $CaPin --force
        if ($LASTEXITCODE -ne 0) { throw "Ghep doi Agent that bai" }
    } finally {
        $env:OGK_AGENT_DATA_DIR = $prevDataDir
        $env:PYTHONPATH = $prevPyPath
    }

    # 6. Khoi chay Agent Service (dev/demo, DNS port 15353) + Tray UI
    Write-Host "[6/6] Khoi chay Agent Service va Tray UI..." -ForegroundColor Yellow
    $AgentCmd = "Set-Location '$RepoRoot'; `$Host.UI.RawUI.WindowTitle = 'OGK-Agent Service (Demo)'; `$env:OGK_AGENT_DATA_DIR = '$AgentDataDir'; `$env:OGK_DNS_PORT = '15353'; `$env:OGK_DNS_UPSTREAM = '$DnsUpstream'; `$env:PYTHONPATH = '$AgentSrc'; & '$AgentPy' -m service run"
    Start-Process powershell -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $AgentCmd

    Start-Sleep -Seconds 2

    $TrayCmd = "Set-Location '$RepoRoot'; `$Host.UI.RawUI.WindowTitle = 'OGK-Tray UI (May tre)'; `$env:OGK_AGENT_DATA_DIR = '$AgentDataDir'; `$env:PYTHONPATH = '$AgentSrc'; & '$AgentPy' -m tray_ui"
    Start-Process powershell -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $TrayCmd

    if (-not $NoBrowser) {
        Start-Process "$ServerUrl/login"
    }

    Write-Host ""
    Write-Host "==================== THONG TIN DEMO 15 PHUT ====================" -ForegroundColor Green
    Write-Host "  Dashboard Phu huynh : $ServerUrl/login"
    Write-Host "  (Neu trinh duyet canh bao chung chi lab -> chon Advanced -> Proceed)"
    Write-Host "  Email demo          : me.lan@demo.example"
    Write-Host "  Mat khau demo       : $DemoPassword"
    Write-Host "  (Neu tai khoan da ton tai tu lan chay truoc, dung mat khau cu cua ban)"
    Write-Host "  Ma ghep doi vua dung: $EnrollCode"
    Write-Host ""
    Write-Host "  Cach dung an toan   : Dong 3 cua so PowerShell (Server / Agent / Tray)"
    Write-Host "                        hoac bam Ctrl+C tai tung cua so."
    Write-Host "================================================================" -ForegroundColor Green
}
finally {
    Pop-Location
}
