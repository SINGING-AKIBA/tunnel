@echo off
setlocal
chcp 65001 >nul
"%~dp0vpnlab.exe" -desktop
if errorlevel 1 pause
endlocal
