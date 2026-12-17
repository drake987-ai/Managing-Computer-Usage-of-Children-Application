<#
.SYNOPSIS
  [ADMIN] Gỡ OpenGuard Kids Agent hợp pháp bằng mật khẩu phụ huynh (F4-5, D-015).

.DESCRIPTION
  Chạy trong PowerShell "Run as Administrator". Script:
    1. hỏi mật khẩu phụ huynh — agent kiểm với server (offline: mật khẩu mở khóa tại máy),
       sai 5 lần → khóa 15 phút; mỗi lần gỡ / thử sai được ghi nhật ký mà phụ huynh và trẻ xem được;
    2. mật khẩu đúng → dừng service (để nó không đặt lại DNS), trả DNS card mạng đúng như cũ,
       xóa luật tường lửa và chính sách trình duyệt tắt DoH;
    3. xóa service và thư mục dữ liệu %ProgramData%\OpenGuardKids.
  Mật khẩu sai → không thay đổi gì.

.EXAMPLE
  .\uninstall_service.ps1 -Python C:\venvs\ogk-agent\Scripts\python.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Python,
    [switch]$KeepData
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'OpenGuardKids'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Cần chạy PowerShell bằng "Run as Administrator".'
}
$AgentSrc = (Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
$env:PYTHONPATH = $AgentSrc

Write-Host '1/4 Kiểm tra mật khẩu phụ huynh...'
& $Python -m service uninstall
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Chưa gỡ: mật khẩu không được chấp nhận.'
    exit $LASTEXITCODE
}

Write-Host '2/4 Dừng service...'
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
}

Write-Host '3/4 Trả DNS và tường lửa như cũ, gỡ chính sách trình duyệt...'
& $Python -m service dns restore
if ($LASTEXITCODE -ne 0) { Write-Warning 'dns restore báo lỗi — kiểm tra DNS card mạng bằng tay.' }
reg.exe import (Join-Path $PSScriptRoot 'browser_policies_remove.reg') | Out-Null
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'OpenGuardKidsTray' -ErrorAction SilentlyContinue

Write-Host '4/4 Xóa service và dữ liệu...'
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    & $Python (Join-Path $AgentSrc 'service\winservice.py') remove
}
if (-not $KeepData) {
    $data = Join-Path $env:ProgramData 'OpenGuardKids'
    if (Test-Path $data) { Remove-Item -Recurse -Force $data }
}
Write-Host 'Đã gỡ OpenGuard Kids khỏi máy này.'
