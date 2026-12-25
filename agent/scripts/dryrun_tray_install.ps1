<#
.SYNOPSIS
  [MANUAL P4-T12] Dry-run cai tray PySide6 tren VM Windows sach, bam gio (D-11, D-014).

.DESCRIPTION
  Khong can quyen Administrator, khong doi gi tren may (chi tao 1 venv tam).
  Script do thoi gian tung buoc va ghi 1 dong vao docs\measurements\dryrun_tray.csv:
    1. tao venv moi;
    2. pip install -r agent\requirements.txt (gom PySide6-Essentials ~70-90 MB);
    3. smoke test giao dien tray o che do offscreen (agent\scripts\tray_smoke.py).
  Ket luan theo D-014: tong thoi gian > ngan sach (mac dinh 15 phut) hoac loi cai PySide6
  => chuyen tray sang pystray (phuong an du phong).
  Sau do nen chay that "python -m tray_ui --demo" de nhin bieu tuong khay + toast (khong do duoc offscreen).

.PARAMETER Python
  python.exe 3.11+ tren VM (mac dinh: "python" trong PATH).

.PARAMETER BudgetMin
  Ngan sach phut cho phan cai tray (D-014 dung 15 phut cho ca README).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File agent\scripts\dryrun_tray_install.ps1
  powershell -ExecutionPolicy Bypass -File agent\scripts\dryrun_tray_install.ps1 -Python C:\Python311\python.exe -KeepVenv
#>
[CmdletBinding()]
param(
    [string]$Python = 'python',
    [string]$VenvDir = (Join-Path $env:TEMP 'ogk-dryrun-venv'),
    [int]$BudgetMin = 15,
    [switch]$KeepVenv
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Req = Join-Path $Root 'agent\requirements.txt'
$Smoke = Join-Path $PSScriptRoot 'tray_smoke.py'
$OutDir = Join-Path $Root 'docs\measurements'
$OutCsv = Join-Path $OutDir 'dryrun_tray.csv'

function Measure-Step([string]$Name, [scriptblock]$Body) {
    Write-Host "== $Name ..."
    $global:LASTEXITCODE = 0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ok = $true
    try { & $Body } catch { $ok = $false; Write-Warning "$Name loi: $($_.Exception.Message)" }
    $sw.Stop()
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { $ok = $false }
    $sec = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    Write-Host ("   {0}: {1} s, ok={2}" -f $Name, $sec, $ok)
    return [pscustomobject]@{ Sec = $sec; Ok = $ok }
}

$pyVersion = (& $Python -c "import sys; print('%d.%d.%d' % sys.version_info[:3])")
Write-Host "Python: $pyVersion  |  venv: $VenvDir  |  ngan sach: $BudgetMin phut"
if (Test-Path $VenvDir) { Remove-Item -Recurse -Force $VenvDir }

$venv = Measure-Step 'tao venv' { & $Python -m venv $VenvDir }
$VenvPy = Join-Path $VenvDir 'Scripts\python.exe'
$pip = Measure-Step 'pip install requirements' {
    & $VenvPy -m pip install --disable-pip-version-check -q -r $Req
}
$smokeOut = ''
$smoke = Measure-Step 'smoke tray (offscreen)' {
    $env:QT_QPA_PLATFORM = 'offscreen'
    $script:smokeOut = (& $VenvPy $Smoke) -join ' '
    Write-Host "   $script:smokeOut"
}
Remove-Item Env:\QT_QPA_PLATFORM -ErrorAction SilentlyContinue

$sizeMb = 0
if (Test-Path $VenvDir) {
    $sizeMb = [math]::Round(((Get-ChildItem $VenvDir -Recurse -File | Measure-Object Length -Sum).Sum / 1MB), 0)
}
$totalSec = $venv.Sec + $pip.Sec + $smoke.Sec
$allOk = $venv.Ok -and $pip.Ok -and $smoke.Ok -and ($smokeOut -like 'SMOKE OK*')
$withinBudget = $totalSec -le ($BudgetMin * 60)
if ($allOk -and $withinBudget) {
    $verdict = 'GIU_PYSIDE6'
} else {
    $verdict = 'AP_DUNG_D014_PYSTRAY'
}

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force $OutDir | Out-Null }
$row = [pscustomobject]@{
    date_utc       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    os             = [Environment]::OSVersion.VersionString
    python         = $pyVersion
    venv_sec       = $venv.Sec
    pip_sec        = $pip.Sec
    smoke_sec      = $smoke.Sec
    total_sec      = $totalSec
    venv_mb        = $sizeMb
    smoke          = $smokeOut
    budget_min     = $BudgetMin
    verdict        = $verdict
}
$row | Export-Csv -Path $OutCsv -Append -NoTypeInformation -Encoding UTF8
Write-Host ''
Write-Host ("TONG: {0} s (~{1} phut) | venv {2} MB | ket luan: {3}" -f $totalSec, [math]::Round($totalSec / 60, 1), $sizeMb, $verdict)
Write-Host "Da ghi: $OutCsv"
if (-not $KeepVenv) { Remove-Item -Recurse -Force $VenvDir -ErrorAction SilentlyContinue }
if ($verdict -ne 'GIU_PYSIDE6') { exit 1 }
