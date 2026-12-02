@echo off
REM One-command start (Windows)
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
pip install -q -r requirements.txt
if not exist .env copy .env.example .env
echo Open http://localhost:8000  (API docs: /docs)
uvicorn app.main:app --host 127.0.0.1 --port 8000
