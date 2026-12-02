"""Checks that need the whole project plus the endpoint inventory: C18 (CSRF) and C19 (login rate limit)."""
import re

from .common import Match
from .loader import SourceFile
from .masking import mask_text
from .models import Endpoint

WRITE = {"POST", "PUT", "PATCH", "DELETE"}
RATE_HINT = re.compile(r"(?i)limiter|flask_limiter|slowapi|express-rate-limit|rateLimit|ratelimit|throttl|rate_limit|django_ratelimit|axes")
CSRF_HINT = re.compile(r"CSRFProtect|csrf|flask_wtf|FlaskForm|csurf|lusca|SESSION_COOKIE_SAMESITE|sameSite", re.I)
SESSION_USE = re.compile(r"session\s*\[|session\.get\(|flask_login|login_user|express-session|cookie-session|req\.session")
LOGIN_PATH = re.compile(r"(?i)/(login|signin|sign-in|auth/login|api/login|token)/?$")


def _snip(f: SourceFile, line: int) -> str:
    return mask_text(f.lines[line - 1].strip())[:300] if 0 < line <= len(f.lines) else ""


def detect_route_projects(files: list[SourceFile], endpoints: list[Endpoint]):
    by = {f.path: f for f in files}
    code = "\n".join(f.text for f in files if f.ext in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
    out = []
    # C18: explicit csrf_exempt is always worth a look
    for f in files:
        if f.ext == ".py":
            for i, line in enumerate(f.lines, 1):
                if re.search(r"@csrf_exempt|\bcsrf\.exempt\(", line) and not line.strip().startswith("#"):
                    out.append(("C18", f.path, Match(i, _snip(f, i), "high", "CSRF protection is switched off for this view")))
    # C18: cookie sessions + state-changing routes + no CSRF defence anywhere
    writes = [e for e in endpoints if (set(e.method.split(",")) & WRITE) and not e.public]
    if writes and SESSION_USE.search(code) and not CSRF_HINT.search(code) and not any(h[0] == "C18" for h in out):
        e = writes[0]
        out.append(("C18", e.file, Match(e.line, _snip(by[e.file], e.line), "medium", "Cookie sessions and state-changing routes, but no CSRF token or SameSite setting found")))
    # C19: login endpoint with no rate-limit library anywhere
    if not RATE_HINT.search(code):
        for e in endpoints:
            if LOGIN_PATH.search(e.path) and (set(e.method.split(",")) & WRITE):
                out.append(("C19", e.file, Match(e.line, _snip(by[e.file], e.line), "medium", f"{e.path} has no visible limit on attempts")))
                break
    return out
