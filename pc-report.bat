@echo off
rem Shows running apps, a safety check, memory, CPU and disks in one report.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pc-report.ps1" %*
if errorlevel 1 echo The report could not be finished. Read the message above.
pause
