import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config
from app.live_checks import validate_target
from app.loader import load_folder, load_zip
from app.main import app
from app.models import Finding, ScanResult
from app.scanner import run_static_scan
from app.scoring import band_of, finalize, risk_of

ROOT = Path(__file__).resolve().parent.parent
VULN, FIXED = ROOT / "demo" / "taskboard", ROOT / "demo" / "taskboard_fixed"
SECRETS = ["9f3a7c1d5e8b", "hunter2pass", "admin123"]


def scan_folder(path):
    files, notes = load_folder(str(path))
    findings, endpoints, more = run_static_scan(files)
    result = ScanResult(scan_id="t", project_name="t", created_at="", files_scanned=len(files),
                        findings=findings, endpoints=endpoints, notes=notes + more)
    finalize(result)
    return result


def zip_of(path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for p in Path(path).rglob("*"):
            if p.is_file():
                z.write(p, f"{Path(path).name}/{p.relative_to(path)}")
    return buf.getvalue()


# ------------------------------------------------------------ detection
def test_vulnerable_app_triggers_every_mvp_check():
    ids = {f.check_id for f in scan_folder(VULN).findings}
    assert {"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10"} <= ids


def test_fixed_app_has_no_findings():
    r = scan_folder(FIXED)
    assert r.findings == [], [(f.check_id, f.file, f.line) for f in r.findings]
    assert r.score >= 85


def test_vulnerable_score_is_low_and_before_after_improves():
    bad, good = scan_folder(VULN), scan_folder(FIXED)
    assert 5 <= bad.score <= 40
    assert good.score - bad.score >= 40


def test_secrets_are_never_exposed():
    r = scan_folder(VULN)
    blob = r.model_dump_json() + "".join(f.context for f in r.findings)
    for s in SECRETS:
        assert s not in blob
    assert any("••••" in f.evidence for f in r.findings if f.check_id == "C1")


def test_endpoint_inventory_flags_unprotected_admin_routes():
    eps = {e.path: e for e in scan_folder(VULN).endpoints}
    assert eps["/admin/users"].auth_status == "unprotected"
    assert eps["/admin/delete/<int:user_id>"].auth_status == "unprotected"
    assert eps["/health"].public and eps["/tasks/<int:task_id>"].ownership_check == "no"
    fixed = {e.path: e for e in scan_folder(FIXED).endpoints}
    assert fixed["/admin/users"].auth_status == "protected"
    assert fixed["/tasks/<int:task_id>"].ownership_check == "yes"


@pytest.mark.parametrize("code,check", [
    ('cur.execute("SELECT * FROM t WHERE a=%s" % a)', "C2"),
    ('el.innerHTML = "<b>" + name', "C3"),
    ("subprocess.run(cmd, shell=True)", "C5"),
    ("const q = `SELECT * FROM users WHERE id=${id}`; db.query(q)", "C2"),
])
def test_individual_patterns(code, check):
    ext = ".js" if ("const" in code or "el." in code) else ".py"
    findings, _, _ = run_static_scan(load_zip(zip_bytes({f"x{ext}": code}))[0])
    assert check in {f.check_id for f in findings}


@pytest.mark.parametrize("code", [
    'cur.execute("SELECT * FROM t WHERE a = ?", (a,))',
    "model.eval()", "re.compile(x).exec(s)", "app.run(debug=False)", 'el.innerHTML = "<b>static</b>"',
    'API_KEY = os.environ["API_KEY"]', 'password_field = "password"', 'token = "your_token_here"',
])
def test_safe_code_is_not_flagged(code):
    findings, _, _ = run_static_scan(load_zip(zip_bytes({"safe.py": code}))[0])
    assert findings == []


def test_express_routes_are_inventoried():
    js = ('app.get("/admin/users", (req, res) => res.json(db.all()));\n'
          'app.get("/me", authenticate, (req, res) => res.json(req.user));\n')
    _, eps, _ = run_static_scan(load_zip(zip_bytes({"server.js": js}))[0])
    status = {e.path: e.auth_status for e in eps}
    assert status == {"/admin/users": "unprotected", "/me": "protected"}


# ------------------------------------------------------------ scoring
def test_scoring_math():
    assert risk_of(5, "high") == 5 and risk_of(4, "medium") == 2.8
    assert [band_of(x) for x in (4, 3, 2, 1.9)] == ["Critical", "High", "Medium", "Low"]
    r = ScanResult(scan_id="x", project_name="x", created_at="", files_scanned=1, findings=[
        Finding(check_id="C1", title="t", file="a", line=1, evidence="e", severity=5, confidence="high", verdict="rejected")])
    finalize(r)
    assert r.score == 100 and r.counts.Critical == 0     # rejected findings do not count


def zip_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, t in files.items():
            z.writestr(n, t)
    return buf.getvalue()


# ------------------------------------------------------------ loader safety
def test_zip_slip_binary_and_dependencies_are_skipped():
    data = zip_bytes({"../evil.py": "eval(x)", "/abs.py": "x=1", "node_modules/a.js": "eval(x)",
                      "ok/app.py": "x = 1", "img.bin": "\x00\x01"})
    files, _ = load_zip(data)
    paths = {f.path for f in files}
    assert not any(".." in x or x.startswith("/") for x in paths)
    assert "evil.py" not in paths and not any("node_modules" in x for x in paths) and "img.bin" not in paths


def test_invalid_zip_is_rejected():
    with pytest.raises(ValueError):
        load_zip(b"not a zip")


# ------------------------------------------------------------ live-check guard
@pytest.mark.parametrize("url", ["http://example.com", "http://10.0.0.5:8000", "http://localhost@evil.com",
                                 "http://evil.com/localhost", "ftp://localhost", "localhost:5000", "http://169.254.169.254"])
def test_live_checks_refuse_non_local_targets(url):
    with pytest.raises(ValueError):
        validate_target(url)


@pytest.mark.parametrize("url,out", [("http://localhost:5000/x", "http://localhost:5000"),
                                     ("http://127.0.0.1:8000", "http://127.0.0.1:8000"), ("http://[::1]:3000", "http://[::1]:3000")])
def test_live_checks_accept_localhost(url, out):
    assert validate_target(url) == out


# ------------------------------------------------------------ API
@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    return TestClient(app)


def test_consent_is_mandatory(client):
    r = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "false"})
    assert r.status_code == 400 and "authorized" in r.json()["detail"]


def test_remote_live_url_is_rejected_before_scanning(client):
    r = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))},
                    data={"consent": "true", "live_url": "https://example.com"})
    assert r.status_code == 400 and "localhost" in r.json()["detail"]


def test_full_flow_scan_patch_rescan_report(client):
    r = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true", "project_name": "TaskBoard"})
    assert r.status_code == 200
    scan = r.json()
    assert scan["status"] == "complete" and "context" not in scan["findings"][0]
    assert scan["ai_status"].startswith("disabled")
    sid, fid = scan["scan_id"], scan["findings"][0]["id"]

    p = client.patch(f"/scan/{sid}/findings/{fid}", json={"verdict": "rejected", "reviewed": True})
    assert p.status_code == 200 and p.json()["score"] > scan["score"]

    rs = client.post("/rescan", files={"file": ("b.zip", zip_of(FIXED))}, data={"consent": "true", "previous_scan_id": sid})
    cmp = rs.json()["comparison"]
    assert rs.json()["score"] >= 85 and cmp["delta"] > 0 and len(cmp["resolved"]) > 5 and cmp["new"] == []

    md = client.get(f"/report/{sid}?format=md")
    assert md.status_code == 200 and "## Endpoint inventory" in md.text and "9f3a7c1d5e8b" not in md.text
    assert "<script" not in client.get(f"/report/{sid}?format=html").text
    assert client.get(f"/report/{sid}?format=docx").status_code == 400
    assert client.get("/scan/doesnotexist").status_code == 404


def test_paste_scan_and_headers(client):
    r = client.post("/scan/paste", json={"consent": True, "files": {"app.py": "app.run(debug=True)"}})
    assert r.status_code == 200 and r.json()["findings"][0]["check_id"] == "C6"
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"


def test_upload_limit(client, monkeypatch):
    monkeypatch.setattr(config, "MAX_UPLOAD_BYTES", 100)
    r = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"})
    assert r.status_code == 413


# ------------------------------------------------------------ Gemini enrichment (mocked, no network)
def test_gemini_enrichment_cache_fallback_and_overrides(monkeypatch, tmp_path):
    import asyncio
    from app import gemini_client as g
    monkeypatch.setattr(config, "CACHE_FILE", tmp_path / "cache.json")
    monkeypatch.setattr(g, "_cache", {}); monkeypatch.setattr(g, "_cache_loaded", True)
    calls = []

    async def fake(f):
        calls.append(f.id)
        if f.check_id == "C6":
            raise RuntimeError("boom")
        return g._Out(verdict="rejected", verdict_reason="Looks like a test fixture.", explanation="AI says hi. sk-live-9f3a7c1d5e8b2a4c6d0e1f23a9f2",
                      fix=g._FixOut(before="a", after="b", steps=["one", "two", "three", "four"]))
    monkeypatch.setattr(g, "_call", fake)
    monkeypatch.setattr(config, "GEMINI_TIMEOUT_S", 2)

    r = scan_folder(VULN)
    overridden = r.findings[0]
    overridden.verdict, overridden.user_override = "confirmed", True
    stats = asyncio.run(g.enrich_findings(r.findings))
    debug = next(f for f in r.findings if f.check_id == "C6")

    assert stats["failed"] == 1 and not debug.ai_enriched and debug.explanation      # static fallback kept
    assert overridden.verdict == "confirmed" and overridden.ai_enriched               # human override wins
    ai = next(f for f in r.findings if f.check_id == "C2")
    assert ai.verdict == "rejected" and len(ai.fix.steps) == 3 and "9f3a7c1d5e8b" not in ai.explanation

    n = len(calls)
    asyncio.run(g.enrich_findings(scan_folder(VULN).findings))                        # second run hits the cache
    assert len(calls) - n == 2                                                       # only the 2 failed C6-type findings retried (x2 attempts)


def test_prompt_contains_only_masked_snippets():
    from app import gemini_client as g
    for f in scan_folder(VULN).findings:
        prompt = g.build_prompt(f)
        assert all(s not in prompt for s in SECRETS) and "untrusted_code" in prompt


# ------------------------------------------------------------ frontend serving and dogfooding
def test_ui_and_demo_zips_are_served(client):
    page = client.get("/")
    assert page.status_code == 200 and "VibeAudit" in page.text and "<script src=\"app.js\">" in page.text
    assert "script-src" not in page.headers["content-security-policy"] and "default-src 'self'" in page.headers["content-security-policy"]
    assert client.get("/app.js").status_code == 200 and client.get("/styles.css").status_code == 200
    z = client.get("/demo/taskboard.zip")
    assert z.status_code == 200 and z.headers["content-type"] == "application/zip"
    assert client.get("/demo/../../etc/passwd.zip").status_code == 404 and client.get("/demo/other.zip").status_code == 404


def test_we_pass_our_own_audit():
    """Dogfooding. The frontend must scan completely clean. In the backend, rules.py, masking.py and lessons.py are skipped
    because they contain the scanner's own patterns, example fix snippets and teaching text (expected false positives).
    Unauthenticated routes (C9/C10) are a documented design choice for a local, consent-gated tool."""
    assert scan_folder(ROOT / "frontend").findings == []
    r = scan_folder(ROOT / "app")
    real = [(f.check_id, f.file, f.line) for f in r.findings
            if f.file not in {"rules.py", "masking.py", "lessons.py", "projectchecks.py", "autofix.py"} and f.confidence == "high" and f.check_id not in {"C9", "C10"}]
    assert real == [], real


# ------------------------------------------------------------ GitHub input
@pytest.mark.parametrize("url,expected", [
    ("https://github.com/pallets/flask", ("pallets", "flask", "HEAD")),
    ("https://github.com/pallets/flask/", ("pallets", "flask", "HEAD")),
    ("https://github.com/pallets/flask.git", ("pallets", "flask", "HEAD")),
    ("https://www.github.com/pallets/flask/tree/main", ("pallets", "flask", "main")),
    ("https://github.com/o/r/tree/feature/login-fix", ("o", "r", "feature/login-fix")),
])
def test_github_url_parsing(url, expected):
    from app.github import parse_repo_url
    assert parse_repo_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://github.com/o/r", "https://evil.com/o/r", "https://github.com.evil.com/o/r", "https://github.com@evil.com/o/r",
    "https://user:pw@github.com/o/r", "https://github.com:8443/o/r", "https://github.com/o", "https://github.com/",
    "https://github.com/o/r/blob/main/app.py", "https://github.com/o/r/tree/../../etc", "https://github.com/-bad/r",
    "https://github.com/o/r r", "file:///etc/passwd", "git@github.com:o/r.git", "", "http://169.254.169.254/latest",
])
def test_github_url_rejects_unsafe_input(url):
    from app.github import parse_repo_url
    with pytest.raises(ValueError):
        parse_repo_url(url)


def test_github_scan_endpoint(client, monkeypatch):
    import app.main as m
    seen = {}

    async def fake_fetch(owner, repo, ref):
        seen["args"] = (owner, repo, ref)
        return zip_of(VULN)
    monkeypatch.setattr(m, "fetch_repo_zip", fake_fetch)
    assert client.post("/scan/github", json={"repo_url": "https://github.com/acme/taskboard"}).status_code == 400   # no consent
    assert client.post("/scan/github", json={"repo_url": "https://evil.com/a/b", "consent": True}).status_code == 400
    r = client.post("/scan/github", json={"repo_url": "https://github.com/acme/taskboard/tree/dev", "consent": True})
    assert r.status_code == 200 and seen["args"] == ("acme", "taskboard", "dev")
    d = r.json()
    assert d["project_name"] == "taskboard" and d["notes"][0].startswith("Source: github.com/acme/taskboard") and d["score"] < 50


def test_github_download_errors_become_400(client, monkeypatch):
    import app.main as m

    async def boom(*a):
        raise ValueError("Repository or branch not found. Only public repositories are supported.")
    monkeypatch.setattr(m, "fetch_repo_zip", boom)
    r = client.post("/scan/github", json={"repo_url": "https://github.com/acme/nope", "consent": True})
    assert r.status_code == 400 and "not found" in r.json()["detail"]


# ================================================================ v2 features
def zbytes(files: dict) -> bytes:
    return zip_bytes(files)


def scan_files(files: dict):
    files = {**files, "zz_keep.py": "x = 1"}          # a root-level file stops the loader from stripping a single top folder
    f, notes = load_zip(zip_bytes(files))
    findings, endpoints, more = run_static_scan(f)
    r = ScanResult(scan_id="t", project_name="t", created_at="", files_scanned=len(f), findings=findings, endpoints=endpoints)
    finalize(r)
    return r


# ---- new checks C14 / C15 / C16
@pytest.mark.parametrize("name,code,check", [
    ("a.py", "CORS(app)", "C14"), ("a.py", 'CORS(app, origins="*")', "C14"), ("a.js", "app.use(cors())", "C14"),
    ("a.js", "app.use(cors({ origin: '*' }))", "C14"), ("a.py", "requests.get(u, verify=False)", "C15"),
    ("settings.py", "ALLOWED_HOSTS = ['*']", "C15"), ("a.js", "const a = {rejectUnauthorized: false}", "C15"),
    ("Dockerfile", "FROM python:3.12\nCMD [\"python\", \"app.py\"]", "C15"),
    (".github/workflows/ci.yml", "on: pull_request_target", "C16"),
    (".github/workflows/ci.yml", "      - run: echo ${{ github.event.issue.title }}", "C16"),
    (".github/workflows/ci.yml", "      - uses: actions/checkout@main", "C16"),
    (".github/workflows/ci.yml", "permissions: write-all", "C16"),
])
def test_new_checks_fire(name, code, check):
    assert check in {f.check_id for f in scan_files({name: code}).findings}


@pytest.mark.parametrize("name,code", [
    ("a.py", 'CORS(app, origins=["https://app.example"])'), ("a.js", "app.use(cors({ origin: ['https://a.example'] }))"),
    ("a.py", "requests.get(u)"), ("Dockerfile", "FROM python:3.12\nUSER app\nCMD [\"python\"]"),
    (".github/workflows/ci.yml", "      - uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab"),
    (".github/workflows/ci.yml", "on: pull_request"), ("a.py", "app.run(host='0.0.0.0')"),
])
def test_new_checks_ignore_safe_config(name, code):
    assert scan_files({name: code}).findings == []


def test_env_file_without_gitignore_is_flagged_and_ignored_when_listed():
    leaky = scan_files({".env": "SECRET_KEY=abcdef123456", "app.py": "x = 1"})
    assert any(f.check_id == "C15" and ".gitignore" in f.evidence for f in leaky.findings)
    ok = scan_files({".env": "SECRET_KEY=abcdef123456", ".gitignore": ".env\n__pycache__/"})
    assert not any(f.check_id == "C15" for f in ok.findings)
    assert not any(f.evidence.count("abcdef123456") for f in leaky.findings)           # still masked


# ---- fix prompt, GitHub issue text, rules file
def test_fix_prompt_and_issue_are_masked_and_useful():
    r = scan_folder(VULN)
    f = next(x for x in r.findings if x.check_id == "C2")
    assert "app.py" in f.fix_prompt and "parameterized" in f.fix_prompt.lower() and f.issue_title.startswith("[Security]")
    blob = " ".join(x.fix_prompt + x.issue_body for x in r.findings)
    assert all(sec not in blob for sec in SECRETS)


def test_rules_file_reflects_scan_and_has_no_secrets(client):
    sid = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"}).json()["scan_id"]
    r = client.get(f"/scan/{sid}/rules-file")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert "Mistakes found in this project" in r.text and "parameterized" in r.text and "baseline rules" in r.text
    assert all(sec not in r.text for sec in SECRETS)
    clean = client.post("/scan", files={"file": ("a.zip", zip_of(FIXED))}, data={"consent": "true"}).json()["scan_id"]
    assert "Mistakes found" not in client.get(f"/scan/{clean}/rules-file").text


# ---- what-if and fix plan
def test_fix_plan_is_consistent():
    from app.scoring import fix_plan, score_of
    r = scan_folder(VULN)
    plan = fix_plan(r.findings)
    assert plan["current"] == r.score and plan["final"] == 100 and sum(i["gain"] for i in plan["items"]) == 100 - r.score
    assert all(a["gain"] >= b["gain"] for a, b in zip(plan["items"], plan["items"][1:]))      # biggest wins first
    ids = plan["items"][0]["finding_ids"]
    assert score_of(r.findings, frozenset(ids)) == plan["items"][0]["score_after"]


def test_whatif_and_plan_endpoints(client):
    sid = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"}).json()["scan_id"]
    plan = client.get(f"/scan/{sid}/plan").json()
    w = client.post(f"/scan/{sid}/whatif", json={"fix_ids": plan["items"][0]["finding_ids"]}).json()
    assert w["projected"] == plan["items"][0]["score_after"] and w["gain"] == plan["items"][0]["gain"] > 0
    assert client.post(f"/scan/{sid}/whatif", json={"fix_ids": []}).json()["gain"] == 0
    assert client.get("/scan/nope/plan").status_code == 404


# ---- status / owner / delete / badges / scans list
def test_status_owner_delete_badges_and_listing(client):
    sid = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true", "generator": "Gemini"}).json()["scan_id"]
    fid = client.get(f"/scan/{sid}").json()["findings"][0]["id"]
    p = client.patch(f"/scan/{sid}/findings/{fid}", json={"status": "in_progress", "owner": "Asha"}).json()
    assert next(f for f in p["findings"] if f["id"] == fid)["status"] == "in_progress"
    assert next(f for f in p["findings"] if f["id"] == fid)["owner"] == "Asha"
    assert client.patch(f"/scan/{sid}/findings/{fid}", json={"status": "bogus"}).status_code == 422
    row = next(x for x in client.get("/scans").json() if x["scan_id"] == sid)
    assert row["generator"] == "Gemini" and row["score"] == p["score"]
    assert "svg" in client.get(f"/badge/{sid}.svg").headers["content-type"]
    assert client.delete(f"/scan/{sid}").json() == {"deleted": True}
    assert client.get(f"/scan/{sid}").status_code == 404 and client.delete(f"/scan/{sid}").status_code == 404


def test_badges():
    assert "Clean scan" in scan_folder(FIXED).badges and "Secrets safe" in scan_folder(FIXED).badges
    bad = scan_folder(VULN)
    assert "Zero Criticals" not in bad.badges and "Secrets safe" not in bad.badges


# ---- share links
def test_share_link_expiry_revoke_and_qr(client, monkeypatch):
    import time
    from app.store import STORE
    sid = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"}).json()["scan_id"]
    sh = client.post(f"/scan/{sid}/share", json={"hours": 2}).json()
    assert sh["url"].endswith("/shared/" + sh["token"]) and "UTC" in sh["expires_at"]
    page = client.get(f"/shared/{sh['token']}")
    assert page.status_code == 200 and "VibeAudit report" in page.text and all(s not in page.text for s in SECRETS)
    assert page.headers["content-security-policy"].startswith("default-src 'none'")
    qr = client.get(f"/shared/{sh['token']}/qr.svg")
    assert qr.status_code == 200 and qr.text.lstrip().startswith(("<?xml", "<svg"))
    assert client.post(f"/scan/{sid}/share", json={"hours": 99}).status_code == 422
    assert client.delete(f"/shared/{sh['token']}").json() == {"revoked": True}
    assert client.get(f"/shared/{sh['token']}").status_code == 404
    short = client.post(f"/scan/{sid}/share", json={"hours": 1}).json()["token"]
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 7200)
    assert client.get(f"/shared/{short}").status_code == 404               # expired
    monkeypatch.undo()
    tok = client.post(f"/scan/{sid}/share", json={"hours": 1}).json()["token"]
    client.delete(f"/scan/{sid}")
    assert client.get(f"/shared/{tok}").status_code == 404                 # deleting a scan kills its links
    assert client.get("/shared/not-a-token").status_code == 404


# ---- coverage, OWASP map, lessons, rules, benchmark, starter pack
def test_coverage_summary_counts_files_and_skips(client):
    data = zip_bytes({"app.py": "from flask import Flask\nx=1", "a.js": "x=1", "logo.png": "x", "node_modules/z.js": "x", "t.html": "<p>", "d/models.py": "from django.db import x"})
    c = client.post("/scan", files={"file": ("a.zip", data)}, data={"consent": "true"}).json()["coverage"]
    assert c["files_by_language"]["Python"] == 2 and c["files_by_language"]["JavaScript"] == 1 and c["files_by_language"]["Templates"] == 1
    assert c["skipped"]["dependency or build folder"] == 1 and c["skipped"]["unsupported file type"] == 1
    assert any("Flask" in x and "analysed" in x for x in c["frameworks"]) and any("Django" in x for x in c["frameworks"])
    assert "C1" in c["checks_run"] and "C11" not in c["checks_run"] and c["total_lines"] > 0


def test_owasp_map_is_honest_and_consistent():
    from app.owasp import OWASP
    from app.rules import CHECKS
    cats = {i: set(c) for i, _, c, _ in OWASP}
    assert len(OWASP) == 10 and not cats["A09"] and cats["A06"] == {"C17"} and cats["A10"] == {"C23"}          # gaps are shown, not hidden
    for c in CHECKS:                                                                             # every check is listed under its own category
        for code in {w[:3] for w in c.owasp.replace("/", " ").split() if w.startswith("A") and w[1:3].isdigit()}:
            assert c.id in cats[code], (c.id, code)


def test_every_check_has_a_lesson_and_rule():
    from app.lessons import LESSONS
    from app.rules import CHECKS
    assert {c.id for c in CHECKS} == set(LESSONS)
    for lesson in LESSONS.values():
        assert lesson["why"] and lesson["rule"] and len(lesson["quiz"]) == 2
        for q in lesson["quiz"]:
            assert 0 <= q["answer"] < len(q["options"]) == 3 and q["explain"]


def test_rules_benchmark_and_starter_pack_endpoints(client):
    rules = client.get("/rules").json()
    assert len(rules) == 23 and all(r["vulnerable"] and r["safe"] for r in rules)
    b = client.get("/benchmark").json()
    assert b["planted"] == 19 and b["detected"] == 19 and b["false_alarms_on_fixed"] == 0 and b["fixed_score"] == 100
    z = client.get("/starter-pack.zip")
    names = zipfile.ZipFile(io.BytesIO(z.content)).namelist()
    assert z.status_code == 200 and any(n.endswith("flask_auth.py") for n in names) and any(n.endswith("express_security.js") for n in names)
    assert len(client.get("/owasp").json()) == 10 and "C1" in client.get("/lessons").json()


def test_starter_pack_passes_our_own_audit():
    from app.starter_pack import FILES
    r = scan_files({n: t for n, t in FILES.items() if not n.endswith(".md")})
    assert [(f.check_id, f.file, f.line) for f in r.findings] == []


# ---- CLI gate
def test_cli_exit_codes(capsys):
    from app.cli import main
    assert main([str(VULN), "--fail-under", "70"]) == 1
    assert main([str(VULN), "--fail-on", "critical"]) == 1
    assert main([str(FIXED), "--fail-under", "90", "--fail-on", "high"]) == 0
    assert main([str(VULN)]) == 0
    assert main([]) == 2
    assert "GATE FAILED" in capsys.readouterr().err


def test_rescan_awards_score_improvement_badge(client):
    sid = client.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"}).json()["scan_id"]
    new = client.post("/rescan", files={"file": ("b.zip", zip_of(FIXED))}, data={"consent": "true", "previous_scan_id": sid}).json()
    assert any(b.startswith("Score +") for b in new["badges"]) and "Clean scan" in new["badges"]
