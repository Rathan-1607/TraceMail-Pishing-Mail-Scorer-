@echo off
setlocal
cd /d "%~dp0"
echo This sets up a localhost HTTPS certificate for TraceMail in your Windows user account.
powershell.exe -NoProfile -File "%~dp0outlook\certificate.ps1" -Mode Trust
if errorlevel 1 (
  pause
  exit /b 1
)
echo In Outlook, install this file: "%~dp0outlook\manifest.xml"
echo Setup instructions: https://localhost:4322/
call "Start Outlook.cmd"
