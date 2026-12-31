@echo off
rem Turns the logs of started programs, scheduled tasks and website names off. Asks for administrator rights.
net session >nul 2>nul || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0forensic-settings.ps1" -Set Off
if errorlevel 1 echo Not every setting was changed. Read the message above.
pause
