@echo off
rem From now on, Windows records files used on USB drives.
net session >nul 2>nul || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0usb-file-log.ps1" -Set On
if errorlevel 1 echo The setting was not changed. Read the message above.
pause
