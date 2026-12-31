@echo off
rem Gets the newest list of known dangerous websites for the report.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0update-bad-sites.ps1"
if errorlevel 1 echo The list could not be updated. Read the message above.
pause
