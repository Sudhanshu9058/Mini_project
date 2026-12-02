"""Hardened snippets to drop into an AI-generated app. Each file is small, commented and safe to copy."""
import io
import zipfile

FILES = {
"README.md": """# VibeAudit secure starter pack

Small, hardened building blocks for AI-generated apps. Copy what you need, then re-scan with VibeAudit.

| File | What it gives you |
|---|---|
| flask_security_headers.py | CSP, X-Frame-Options, nosniff and cache headers on every response |
| flask_auth.py | login_required and admin_required decorators (deny by default) |
| flask_rate_limit.py | a tiny in-memory login rate limiter |
| flask_validation.py | request validation with pydantic |
| flask_config.py | secrets from the environment and safe cookie settings |
| fastapi_auth.py | an auth dependency for FastAPI routes |
| express_security.js | helmet, rate limiting, CORS allow-list and zod validation |

These are starting points, not a full security solution. Review them before using them in production.
""",
"flask_security_headers.py": '''"""Add safe default headers to every response."""
from flask import Flask


def install_security_headers(app: Flask) -> None:
    @app.after_request
    def add_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["Cache-Control"] = "no-store"
        return resp
''',
"flask_auth.py": '''"""Deny-by-default decorators. Stack them: @login_required then @admin_required."""
from functools import wraps

from flask import abort, session


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            abort(401)
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            abort(403)
        return view(*args, **kwargs)
    return wrapper
''',
"flask_rate_limit.py": '''"""A tiny sliding-window limiter for login attempts. Use Redis or Flask-Limiter for multi-server apps."""
import time
from collections import defaultdict, deque

from flask import abort, request

_hits: dict[str, deque] = defaultdict(deque)


def limit(max_calls: int = 5, per_seconds: int = 60):
    def deco(view):
        def wrapper(*args, **kwargs):
            key, now = request.remote_addr or "unknown", time.time()
            q = _hits[key]
            while q and now - q[0] > per_seconds:
                q.popleft()
            if len(q) >= max_calls:
                abort(429)
            q.append(now)
            return view(*args, **kwargs)
        wrapper.__name__ = view.__name__
        return wrapper
    return deco
''',
"flask_validation.py": '''"""Validate request bodies with pydantic and return a clear 400 on bad input."""
from flask import abort, request
from pydantic import BaseModel, ValidationError, constr


class TaskIn(BaseModel):
    title: constr(min_length=1, max_length=100)


def parse_task() -> TaskIn:
    try:
        return TaskIn.model_validate(request.get_json(silent=True) or {})
    except ValidationError:
        abort(400)
''',
"flask_config.py": '''"""Secrets come from the environment. Cookies are locked down."""
import os

SECRET_KEY = os.environ["SECRET_KEY"]
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
DEBUG = os.environ.get("FLASK_DEBUG") == "1"
''',
"fastapi_auth.py": '''"""Auth dependency for FastAPI. Replace the token check with your real verification."""
import os

from fastapi import Depends, Header, HTTPException


def get_current_user(authorization: str = Header(default="")) -> str:
    expected = os.environ["API_TOKEN"]
    if authorization != f"Bearer {expected}":
        raise HTTPException(status_code=401, detail="Not authenticated")
    return "user"


# Use it on a route:  def admin_page(user: str = Depends(get_current_user)): ...
''',
"express_security.js": '''// Express hardening: npm i helmet express-rate-limit cors zod
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const cors = require("cors");
const { z } = require("zod");

function harden(app) {
  app.use(helmet());
  app.use(cors({ origin: ["https://your-frontend.example"] }));
  app.use("/login", rateLimit({ windowMs: 60_000, max: 5 }));
}

const taskSchema = z.object({ title: z.string().min(1).max(100) });
function validateTask(req, res, next) {
  const parsed = taskSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid input" });
  req.body = parsed.data;
  next();
}

module.exports = { harden, validateTask };
''',
}


def build_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in FILES.items():
            z.writestr(f"vibeaudit-starter-pack/{name}", text)
    return buf.getvalue()
