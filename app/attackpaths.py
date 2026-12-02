"""Attack-path view: chains of findings explained as plain-language stories.

Stories describe what could happen and how to break the chain. They contain no exploit payloads or step-by-step attack
instructions, because the goal is to help people decide what to fix first.
"""
from .scoring import band_of

# (id, title, [any-of groups that must ALL be present], story steps, how to break the chain)
CHAINS = [
    ("anon-admin", "Anyone can use the admin features", [{"C9"}],
     ["A visitor finds an admin or delete URL.", "The route does not ask who they are.", "They can list or remove other people's data."],
     ["Add login and a role check to the route."]),
    ("injection-open-door", "Injection through a door that is not locked", [{"C2", "C5", "C22", "C23"}, {"C9", "C8", "C19"}],
     ["User input reaches a database query, command, file or URL.", "The route has no login or validation in front of it.", "An anonymous visitor can reach the dangerous call."],
     ["Use parameterized queries and safe APIs.", "Put authentication and validation in front of the route."]),
    ("forged-session", "Forged sessions", [{"C7"}, {"C1", "C20"}],
     ["The session or token signing key is weak or visible in the code.", "Anyone who learns it can create a valid-looking session.", "They can act as any user."],
     ["Move the key to an environment variable and use a long random value.", "Verify token signatures."]),
    ("stolen-db", "A leaked database becomes leaked passwords", [{"C4"}, {"C1", "C2", "C17"}],
     ["Data is exposed through leaked credentials, an injection or an outdated library.", "Passwords are stored with a fast, weak hash.", "Most passwords can be recovered quickly and reused on other sites."],
     ["Hash passwords with bcrypt or argon2.", "Remove hardcoded database credentials and fix the exposure."]),
    ("code-exec", "User text can run as code", [{"C5"}],
     ["User input reaches eval, exec or a shell command.", "The server treats it as instructions.", "An attacker could run commands on the server."],
     ["Replace eval with ast.literal_eval or a parser.", "Use subprocess without a shell."]),
    ("xss-session", "Script injection steals sessions", [{"C3"}, {"C7"}],
     ["User content is shown as raw HTML.", "The session cookie can be read by scripts (no HttpOnly).", "An injected script can take over a logged-in session."],
     ["Show user content as text.", "Set HttpOnly, Secure and SameSite on cookies."]),
    ("read-others", "Reading other people's records", [{"C10"}],
     ["A record is loaded by the ID in the URL.", "Nothing checks that it belongs to the logged-in user.", "Changing the ID shows someone else's data."],
     ["Filter by the current user when loading the record."]),
    ("debug-leak", "Error pages reveal secrets", [{"C6"}, {"C1", "C7", "C15"}],
     ["Debug mode shows code and settings on an error.", "Secrets or weak settings are in that code.", "A single error can expose what attackers need."],
     ["Turn debug off outside development.", "Move secrets out of the code."]),
    ("password-guessing", "Unlimited password guessing", [{"C19"}, {"C4"}],
     ["The login accepts unlimited attempts.", "Weak password storage makes cracked passwords more likely to matter.", "Automated guessing can eventually succeed."],
     ["Rate-limit login attempts.", "Use a slow password hash."]),
    ("outdated-lib", "Known bugs in outdated libraries", [{"C17"}],
     ["A library in the dependency list has a public advisory.", "Attackers scan the internet for that exact version.", "The flaw can be used without finding anything new in your code."],
     ["Upgrade to the fixed version and re-test."]),
    ("proxy", "The server fetches what attackers choose", [{"C23"}],
     ["The server requests a URL taken from user input.", "It can reach internal services attackers cannot.", "Internal data or cloud metadata may be exposed."],
     ["Allow only known hosts and block private addresses."]),
    ("pipeline", "Build pipeline takeover", [{"C16"}],
     ["A workflow uses untrusted text, unpinned actions or broad permissions.", "It runs with access to secrets.", "A crafted pull request or a changed action could steal them."],
     ["Pass untrusted text through env variables.", "Pin actions to a commit and reduce permissions."]),
    ("csrf", "Actions performed in a user's name", [{"C18"}],
     ["The app trusts the browser's cookie on state-changing requests.", "No token proves the request came from your page.", "A malicious site can trigger actions for a logged-in user."],
     ["Add CSRF tokens and SameSite cookies."]),
]


def attack_paths(findings) -> list[dict]:
    if hasattr(findings, "findings"):
        findings = findings.findings
    live = [f for f in findings if getattr(f, "verdict", None) != "rejected" and not getattr(f, "suppressed", False)]
    by_check: dict[str, list] = {}
    for f in live:
        by_check.setdefault(f.check_id, []).append(f)
    out = []
    for cid, title, needs, steps, fixes in CHAINS:
        groups = [[f for c in group for f in by_check.get(c, [])] for group in needs]
        if not all(groups):
            continue
        involved = {f.id: f for g in groups for f in g}
        risk = max(f.risk for f in involved.values())
        if len(needs) > 1:
            risk = min(5.0, risk + 0.5)                 # a real chain is worse than its parts
        out.append({"id": cid, "title": title, "band": band_of(risk), "risk": round(risk, 1), "steps": steps, "break_it": fixes,
                    "finding_ids": sorted(involved), "checks": sorted({f.check_id for f in involved.values()})})
    return sorted(out, key=lambda p: -p["risk"])
