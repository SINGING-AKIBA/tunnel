@echo off
setlocal
chcp 65001 >nul
"%~dp0vpnlab.exe" -desktop -ref codex/linux-windows-vpn-lab
if errorlevel 1 pause
endlocal
