@echo off
title VibeAudit Security Auditor
echo ========================================================
echo Starting VibeAudit Security Auditor Server...
echo Server URL: http://127.0.0.1:8000
echo ========================================================
cd /d "%~dp0"
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8000"
python run.py
pause
