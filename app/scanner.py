"""Orchestrates the static scan: rule engine + endpoint inventory -> findings."""
import hashlib
import re

from .loader import SourceFile
from .masking import mask_text
from .models import Endpoint, Finding, Fix
from .projectchecks import detect_route_projects
from .routes import analyze_routes
from .taint import detect_taint
from .common import Match
from .models import Coverage
from .rules import CHECKS, CHECK_BY_ID, CheckDef, detect_js_flows, detect_project
from .scoring import band_of, risk_of


def context_for(f: SourceFile, line: int, radius: int = 3) -> str:
    lo, hi = max(0, line - 1 - radius), min(len(f.lines), line + radius)
    return mask_text("\n".join(f"{n + 1}: {f.lines[n][:200]}" for n in range(lo, hi)))


def fingerprint(check_id: str, file: str, evidence: str) -> str:
    norm = re.sub(r"\s+", "", evidence)
    return hashlib.sha1(f"{check_id}|{file}|{norm}".encode()).hexdigest()[:16]


def is_test_file(path: str) -> bool:
    """Return True if path represents a test, mock, fixture or spec file."""
    p = path.replace("\\", "/").lower()
    parts = p.split("/")
    if any(part in {"test", "tests", "__tests__", "spec", "specs", "mock", "mocks", "fixtures"} for part in parts[:-1]):
        return True
    name = parts[-1]
    if name.startswith("test_") or name.startswith("spec_"):
        return True
    base = name.rsplit(".", 1)[0] if "." in name else name
    if base.endswith(("_test", ".test", "_spec", ".spec")):
        return True
    return False


def make_finding(check: CheckDef, file: str, m: Match, context: str = "", source: str = "static") -> Finding:
    sev = m.severity or check.severity
    evidence = mask_text(m.snippet)[:300]
    risk = risk_of(sev, m.confidence)
    low = m.confidence == "low"
    return Finding(
        check_id=check.id, title=check.title, file=file, line=m.line, evidence=evidence, severity=sev,
        confidence=m.confidence, risk=risk, band=band_of(risk),
        verdict="needs_validation" if low else "confirmed",
        verdict_reason=(m.note + " Confidence is low, so a human should confirm.") if low else m.note,
        explanation=m.explanation or check.explanation,
        fix=Fix(before=m.fix_before or check.fix_before, after=m.fix_after or check.fix_after, steps=list(m.steps or check.steps)),
        owasp_category=check.owasp, source=source, context=mask_text(context),
        is_test=is_test_file(file),
        fingerprint=fingerprint(check.id, file, evidence))


def run_static_scan(files: list[SourceFile]) -> tuple[list[Finding], list[Endpoint], list[str]]:
    by_path = {f.path: f for f in files}
    findings: list[Finding] = []
    for f in files:
        for check in CHECKS:
            if check.detector:
                for m in check.detector(f):
                    findings.append(make_finding(check, f.path, m, context_for(f, m.line)))
    endpoints, route_matches = analyze_routes(files)
    for cid, path, m in route_matches:
        findings.append(make_finding(CHECK_BY_ID[cid], path, m, context_for(by_path[path], m.line)))
    for cid, path, m in detect_project(files) + detect_route_projects(files, endpoints):
        findings.append(make_finding(CHECK_BY_ID[cid], path, m, context_for(by_path[path], m.line)))
    flows = []                                           # data-flow hits are stronger than pattern hits, so they go first
    for f in files:
        for cid, m in detect_taint(f) + detect_js_flows(f):
            flows.append(make_finding(CHECK_BY_ID[cid], f.path, m, context_for(f, m.line)))
    for fl in flows:                                     # replace an earlier pattern hit for the same problem (up to 6 lines above)
        findings = [x for x in findings if not (x.check_id == fl.check_id and x.file == fl.file and 0 <= fl.line - x.line <= 6)]
    findings = flows + findings
    seen, unique = set(), []
    for fd in findings:
        key = (fd.check_id, fd.file, fd.line)
        if key not in seen:
            seen.add(key)
            unique.append(fd)
    unique.sort(key=lambda x: (-x.risk, x.check_id, x.file, x.line))
    assign_ids(unique)
    notes = []
    if not any(f.ext in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} for f in files):
        notes.append("No Python or JavaScript source files were found, so most checks had nothing to analyse.")
    return unique, endpoints, notes


def assign_ids(findings: list[Finding], start: int = 1) -> None:
    for n, fd in enumerate(findings, start):
        if not fd.id:
            fd.id = f"F-{n:02d}"


_LANG = {".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript (React)", ".ts": "TypeScript",
         ".tsx": "TypeScript (React)", ".html": "Templates", ".htm": "Templates", ".jinja": "Templates", ".j2": "Templates", ".env": "Env files"}
_FRAMEWORKS = [("Flask", r"(?:from|import)\s+flask\b", True), ("FastAPI", r"(?:from|import)\s+fastapi\b", True),
               ("Express", r"""require\(\s*["']express["']\s*\)|from\s+["']express["']""", True),
               ("Django", r"(?:from|import)\s+django\b", True)]


def build_coverage(files: list[SourceFile], skipped: dict, live_ran: bool) -> Coverage:
    langs: dict[str, int] = {}
    for f in files:
        key = _LANG.get(f.ext) or ("Config" if f.ext in {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties"} else "Other")
        langs[key] = langs.get(key, 0) + 1
    text = "\n".join(f.text for f in files if f.ext in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
    frameworks = [f"{n} ({'routes analysed' if ok else 'detected, routes NOT analysed'})" for n, rx, ok in _FRAMEWORKS if re.search(rx, text)]
    return Coverage(files_by_language=dict(sorted(langs.items(), key=lambda kv: -kv[1])), skipped=dict(skipped),
                    checks_run=[c.id for c in CHECKS if c.kind != "live" or live_ran], frameworks=frameworks,
                    total_lines=sum(len(f.lines) for f in files))
