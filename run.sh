#!/usr/bin/env sh
# One-command start (macOS/Linux): creates a venv, installs dependencies, starts VibeAudit on http://localhost:8000
set -e
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
echo "Open http://localhost:8000  (API docs: /docs)"
exec uvicorn app.main:app --host 127.0.0.1 --port 8000
