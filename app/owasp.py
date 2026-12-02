"""OWASP Top 10 (2021) coverage map. Levels are deliberately conservative: nothing is claimed as fully covered."""

OWASP = [
    ("A01", "Broken Access Control", ["C9", "C10", "C13", "C18", "C21", "C22"], "Missing auth, ownership and CSRF checks, open redirects, path traversal. Not covered: business-logic access rules."),
    ("A02", "Cryptographic Failures", ["C1", "C4", "C20"], "Hardcoded secrets, weak password hashing, unsafe JWT. Not covered: TLS setup, data-at-rest encryption."),
    ("A03", "Injection", ["C2", "C3", "C5", "C8"], "SQL, XSS, command and code injection. Python data flow is tracked inside one function only; JavaScript uses same-line patterns."),
    ("A04", "Insecure Design", ["C8"], "Only input validation is checked. Design flaws need a human threat-modelling review."),
    ("A05", "Security Misconfiguration", ["C1", "C6", "C7", "C11", "C12", "C14", "C15"], "Hardcoded secrets, debug mode, cookies, headers, CORS, risky config."),
    ("A06", "Vulnerable and Outdated Components", ["C17"], "A small bundled advisory list (about 20 well-known issues). Use pip-audit, npm audit or OSV for a complete check."),
    ("A07", "Identification and Authentication Failures", ["C4", "C7", "C19", "C20"], "Weak hashing, session settings, missing login rate limit, JWT. Not covered: MFA, account lockout policy."),
    ("A08", "Software and Data Integrity Failures", ["C5", "C16"], "Unsafe deserialization and risky CI workflows."),
    ("A09", "Security Logging and Monitoring Failures", [], "Not covered."),
    ("A10", "Server-Side Request Forgery", ["C23"], "Python flow into requests/httpx/urlopen and simple JavaScript patterns."),
]


def owasp_map(check_ids_by_cat=None) -> list[dict]:
    return [{"id": i, "name": n, "checks": c, "level": "partial" if c else "not_covered", "note": note} for i, n, c, note in OWASP]
