@echo off
chcp 65001 >nul
title OpenGuard Kids - 1-Click Demo Launcher
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_demo.ps1" %*
if errorlevel 1 (
    echo.
    echo [LOI] Khong the khoi chay demo. Xem thong bao o tren.
    pause
)
