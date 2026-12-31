@echo off
rem Starts a harmless program that the report shows as WARNING, for practice.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0test-warning.ps1"
pause
