@echo off
rem USB history, USB files and all Windows events in one report. Asks for administrator rights.
net session >nul 2>nul || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0forensic-report.ps1" -Ask
if errorlevel 1 echo The report could not be finished. Read the message above.
pause
