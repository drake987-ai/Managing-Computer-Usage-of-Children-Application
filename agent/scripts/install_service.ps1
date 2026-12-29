<#
.SYNOPSIS
  [ADMIN] Cài OpenGuard Kids Agent thành Windows Service (D-1, M5).

.DESCRIPTION
  Chạy trong PowerShell "Run as Administrator" trên máy của trẻ, SAU KHI đã ghép đôi
  (`python -m service enroll ...`, xem README). Script:
    1. kiểm tra quyền Administrator và Python;
    2. đặt pythonservice.exe cùng DLL của Python và pywin32 vào venv\Scripts;
    3. cài service "OpenGuardKids" (LocalSystem, tự khởi động) — hiện rõ trong services.msc;
    4. đặt Recovery Options: khởi động lại sau 5 s / 5 s / 30 s, đếm lại sau 1 ngày (M5);
    5. trỏ DNS các card mạng về bộ lọc cục bộ + luật tường lửa 53/853 (F2-7);
    6. nhập chính sách trình duyệt tắt DoH (F2-6), cho biểu tượng khay tự chạy khi đăng nhập
       (HKLM Run "OpenGuardKidsTray", NT1/F5-9) và khởi động service.
  Không có gì bị ẩn: service có tên + mô tả thật, gỡ bằng uninstall_service.ps1 + mật khẩu phụ huynh.

.PARAMETER Python
  Đường dẫn python.exe của môi trường đã cài agent\requirements.txt.

.EXAMPLE
  .\install_service.ps1 -Python C:\venvs\ogk-agent\Scripts\python.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Python,
    [switch]$SkipDns,
    [switch]$SkipBrowserPolicy
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'OpenGuardKids'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Cần chạy PowerShell bằng "Run as Administrator".'
}
if (-not (Test-Path $Python)) { Write-Error "Không thấy Python: $Python" }

$AgentSrc = (Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
$Scripts = $PSScriptRoot
$env:PYTHONPATH = $AgentSrc

Write-Host '1/5 Chuẩn bị pythonservice.exe...'
# Phải nằm trong <venv>\Scripts: đặt ở gốc venv thì Python tìm thư viện ở thư mục cha của venv và
# không thấy pywin32. DLL đặt cạnh nó vì LocalSystem không dùng PATH của người cài.
$prefixes = & $Python -c "import sys; print(sys.base_prefix); print(sys.prefix)"
if ($LASTEXITCODE -ne 0) { Write-Error 'Không chạy được Python của venv.' }
$PyBase, $Venv = $prefixes
if ($PyBase -match '\\(WindowsApps|Users)\\') {
    Write-Error "Python nằm ở $PyBase nên service và tài khoản trẻ không dùng được. Cài Python từ python.org, chọn 'Install for all users', rồi tạo lại venv."
}
$dlls = @(Get-ChildItem $PyBase -Filter 'python3*.dll') + @(Get-ChildItem $PyBase -Filter 'vcruntime*.dll') +
    @(Get-ChildItem (Join-Path $Venv 'Lib\site-packages\pywin32_system32') -Filter '*.dll')
if ($PyBase -ne $Venv) {
    $SvcDir = Join-Path $Venv 'Scripts'
    $SvcExe = Join-Path $SvcDir 'pythonservice.exe'
    # Bản cài cũ có thể đã chuyển tệp này từ thư viện pywin32 ra gốc venv.
    $source = @((Join-Path $Venv 'Lib\site-packages\win32\pythonservice.exe'), (Join-Path $Venv 'pythonservice.exe')) |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($source) { Copy-Item $source $SvcExe -Force }
    if (-not (Test-Path $SvcExe)) { Write-Error 'Không thấy pythonservice.exe: cài lại agent\requirements.txt.' }
    $dlls | Copy-Item -Destination $SvcDir -Force
}

Write-Host "2/5 Cài service $ServiceName (LocalSystem, tự khởi động)..."
& $Python (Join-Path $AgentSrc 'service\winservice.py') --startup auto install
if ($LASTEXITCODE -ne 0) { Write-Error 'Cài service thất bại.' }
# pythonservice.exe cần thấy mã nguồn agent: đặt PYTHONPATH riêng cho service (không đổi biến hệ thống).
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
New-ItemProperty -Path $svcKey -Name Environment -PropertyType MultiString -Value @("PYTHONPATH=$AgentSrc") -Force | Out-Null

Write-Host '3/5 Recovery Options: khởi động lại khi bị dừng bất thường...'
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

if (-not $SkipDns) {
    Write-Host '4/5 Trỏ DNS về bộ lọc cục bộ + tường lửa 53/853...'
    & $Python -m service dns apply
    if ($LASTEXITCODE -ne 0) { Write-Warning 'dns apply báo lỗi — xem thông báo ở trên.' }
}
if (-not $SkipBrowserPolicy) {
    reg.exe import (Join-Path $Scripts 'browser_policies.reg') | Out-Null
}

# NT1/F5-9: biểu tượng khay chạy khi bất kỳ ai đăng nhập (không có icon → service tự dừng kiểm soát).
$Pythonw = Join-Path (Split-Path $Python) 'pythonw.exe'
if (-not (Test-Path $Pythonw)) { $Pythonw = $Python }
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$trayCmd = '"' + $Pythonw + '" "' + (Join-Path $AgentSrc 'tray_ui\__main__.py') + '"'
New-ItemProperty -Path $runKey -Name 'OpenGuardKidsTray' -PropertyType String -Value $trayCmd -Force | Out-Null

Write-Host '5/5 Khởi động service...'
Start-Service $ServiceName
Get-Service $ServiceName | Format-Table -AutoSize Name, DisplayName, Status, StartType
sc.exe qfailure $ServiceName
Write-Host 'Xong. Kiểm tra icon OpenGuard Kids ở khay hệ thống khi trẻ đăng nhập.'
