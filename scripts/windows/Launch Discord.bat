@echo off
setlocal

powershell.exe -NoProfile -File "%~dp0scripts\launch-discord.ps1"

if errorlevel 1 (
    echo.
    echo Failed to launch Discord through PacketSail.
    pause
)
