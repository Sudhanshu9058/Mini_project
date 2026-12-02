"""Tests for the newer features: dependency/CSRF/rate-limit/JWT/redirect/path/SSRF checks, data-flow tracking, Django routes,
auto-fix patches, baseline, history, Hindi text, SARIF, PR comments, CLI formats, GitHub re-scan, Ask-Gemini, PDF export,
the optional access code, and the integration files."""
import io
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config, gemini_client
from app.main import app
from tests.test_vibeaudit import FIXED, ROOT, SECRETS, VULN, scan_files, scan_folder, zip_bytes, zip_of


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(config, "ACCESS_CODE", "")
    return TestClient(app)


def ids(result):
    return {f.check_id for f in result.findings}


def post_scan(client, folder=VULN, **data):
    r = client.post("/scan", files={"file": ("a.zip", zip_of(folder))}, data={"consent": "true", **data})
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- Django (regression: this used to crash with NameError)
DJ = {"proj/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('admin/users/', views.admin_users), path('me/', views.me), path('pay/<int:pk>/', views.PayView.as_view())]\n",
      "proj/views.py": "from django.contrib.auth.decorators import login_required\nfrom django.views import View\n\ndef admin_users(request):\n    return 1\n\n@login_required\ndef me(request):\n    return 2\n\nclass PayView(View):\n    def post(self, request, pk):\n        return 3\n"}


def test_django_routes_are_inventoried_without_crashing():
    r = scan_files(DJ)
    eps = {e.path: e for e in r.endpoints}
    assert eps["/admin/users/"].auth_status == "unprotected" and eps["/me/"].auth_status == "protected"
    assert eps["/pay/<int:pk>/"].ownership_check == "no"
    assert {"C9", "C10"} <= ids(r)


def test_django_csrf_exempt_is_flagged():
    assert "C18" in ids(scan_files({"v.py": "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef pay(request):\n    return 1\n"}))


# ---------------------------------------------------------------- C17 dependencies
def test_vulnerable_dependencies_are_found_with_versions_and_patch_free_fix():
    r = scan_files({"requirements.txt": "flask==2.0.1\nrequests>=2.25.0\npyyaml==6.0.1\nfastapi==0.110.0\n"})
    by_line = {f.line: f for f in r.findings if f.check_id == "C17"}
    assert by_line[1].confidence == "high" and "CVE-" in by_line[1].explanation
    assert by_line[2].confidence == "low" and "Fixed in" in by_line[2].verdict_reason       # a range is only a hint
    assert 3 not in by_line and 4 not in by_line                                                # fixed or unknown versions stay quiet
    assert "flask" in by_line[1].fix.after and by_line[1].fix.after != by_line[1].fix.before


def test_package_json_dependencies():
    r = scan_files({"package.json": '{"dependencies": {"lodash": "4.17.10", "left-pad": "1.3.0"}}'})
    assert [f.title for f in r.findings if f.check_id == "C17"] and "lodash" in r.findings[0].evidence
    assert not scan_files({"package.json": '{"dependencies": {"lodash": "4.17.21"}}'}).findings


# ---------------------------------------------------------------- C18 CSRF, C19 login rate limit
FLASK_LOGIN = ("from flask import Flask, request, session\napp = Flask(__name__)\n{extra}\n"
               "@app.route('/login', methods=['POST'])\ndef login():\n    session['u'] = request.form['u']\n    return 'ok'\n"
               "@app.route('/transfer', methods=['POST'])\ndef transfer():\n    return 'moved'\n")


def test_csrf_and_rate_limit_are_flagged_and_cleared_by_defences():
    bad = scan_files({"app.py": FLASK_LOGIN.format(extra="")})
    assert {"C18", "C19"} <= ids(bad)
    good = scan_files({"app.py": FLASK_LOGIN.format(extra="from flask_wtf.csrf import CSRFProtect\nfrom flask_limiter import Limiter\nCSRFProtect(app)\nlimiter = Limiter(app)")})
    assert not ({"C18", "C19"} & ids(good))


# ---------------------------------------------------------------- C20-C23 and data-flow tracking
FLOW = "from flask import Flask, request, send_file, redirect\nimport requests\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n{body}\n"


@pytest.mark.parametrize("body,check", [
    ("    return redirect(request.args['next'])", "C21"),
    ("    return send_file(request.args['name'])", "C22"),
    ("    u = request.args['url']\n    return requests.get(u).text", "C23"),
    ("    n = request.args['n']\n    q = 'SELECT * FROM t WHERE n=' + n\n    return str(db.execute(q))", "C2"),
])
def test_user_input_reaching_a_dangerous_call_is_flagged(body, check):
    r = scan_files({"a.py": FLOW.format(body=body)})
    hit = next(f for f in r.findings if f.check_id == check)
    assert hit.confidence == "high"


@pytest.mark.parametrize("body", [
    "    n = int(request.args['n'])\n    return send_file('/data/%d.txt' % n)",
    "    return redirect('/home')",
    "    from werkzeug.utils import secure_filename\n    return send_file('/data/' + secure_filename(request.args['n']))",
])
def test_sanitised_or_constant_values_are_not_high_confidence_hits(body):
    r = scan_files({"a.py": FLOW.format(body=body)})
    assert not [f for f in r.findings if f.check_id in {"C21", "C22", "C23"} and f.confidence == "high"]


def test_jwt_verification_disabled_is_flagged():
    assert "C20" in ids(scan_files({"a.py": "import jwt\ndata = jwt.decode(tok, options={'verify_signature': False})\n"}))
    assert "C20" not in ids(scan_files({"a.py": "import jwt\ndata = jwt.decode(tok, KEY, algorithms=['HS256'])\n"}))


def test_express_open_redirect_is_flagged():
    r = scan_files({"s.js": "const app = require('express')();\napp.get('/go', (req, res) => res.redirect(req.query.next));\n"})
    assert "C21" in ids(r)


# ---------------------------------------------------------------- auto-fix patches
needs_patch = pytest.mark.skipif(shutil.which("patch") is None, reason="the 'patch' tool is not installed")


def _unzip(data: bytes, dest: Path) -> Path:
    target = dest / "unzipped"
    target.mkdir(parents=True, exist_ok=True)
    zipfile.ZipFile(io.BytesIO(data)).extractall(target)
    return next(p for p in target.iterdir() if p.is_dir())


@needs_patch
def test_combined_patch_applies_cleanly_and_removes_the_fixed_findings(client, tmp_path):
    scan = post_scan(client)
    patch = client.get(f"/scan/{scan['scan_id']}/patch")
    assert patch.status_code == 200 and "attachment" in patch.headers["content-disposition"]
    assert all(s not in patch.text for s in SECRETS)
    root = _unzip(zip_of(VULN), tmp_path)
    done = subprocess.run(["patch", "-p1", "-d", str(root)], input=patch.text, text=True, capture_output=True)
    assert done.returncode == 0, done.stdout + done.stderr
    before, after = {(f["check_id"], f["file"]) for f in scan["findings"]}, scan_folder(root)
    gone = before - {(f.check_id, f.file) for f in after.findings}
    assert {"C5", "C6", "C3"} <= {c for c, _ in gone}                    # eval, debug mode, |safe: all fixed by the patch
    assert after.score > scan["score"]
    compile((root / "app.py").read_text(), "app.py", "exec")           # the patched file is still valid Python


def test_each_fixable_finding_has_its_own_diff_and_unfixable_ones_do_not():
    r = scan_folder(VULN)
    from app.autofix import build_patches
    from app.loader import load_folder
    build_patches(load_folder(str(VULN))[0], r.findings)
    patched = {f.check_id for f in r.findings if f.patch}
    assert {"C5", "C6", "C3"} <= patched and "C1" not in patched and "C2" not in patched   # secrets and SQL need human judgement
    assert all(f.patch.startswith("--- a/") for f in r.findings if f.patch)


def test_patch_endpoint_404_when_nothing_is_fixable(client):
    sid = post_scan(client, FIXED)["scan_id"]
    assert client.get(f"/scan/{sid}/patch").status_code == 404


# ---------------------------------------------------------------- baseline (accepted risk)
def test_baseline_accept_export_and_reuse(client):
    scan = post_scan(client)
    sid, f = scan["scan_id"], next(x for x in scan["findings"] if x["check_id"] == "C6")
    r = client.patch(f"/scan/{sid}/findings/{f['id']}", json={"baseline": True, "baseline_reason": "local dev only"}).json()
    got = next(x for x in r["findings"] if x["id"] == f["id"])
    assert got["suppressed"] and got["status"] == "accepted" and r["score"] > scan["score"]
    exported = client.get(f"/scan/{sid}/baseline.json")
    assert exported.status_code == 200 and "attachment" in exported.headers["content-disposition"]
    data = exported.json()
    assert data["version"] == 1 and data["entries"][0]["reason"] == "local dev only" and len(data["entries"][0]["fingerprint"]) == 16

    again = client.post("/scan", files={"file": ("a.zip", zip_of(VULN)), "baseline": ("b.json", json.dumps(data))}, data={"consent": "true"}).json()
    assert again["score"] == r["score"] and any("Baseline applied" in n for n in again["notes"])
    assert next(x for x in again["findings"] if x["check_id"] == "C6")["suppressed"]
    back = client.patch(f"/scan/{sid}/findings/{f['id']}", json={"baseline": False}).json()
    assert back["score"] == scan["score"] and not next(x for x in back["findings"] if x["id"] == f["id"])["suppressed"]


@pytest.mark.parametrize("bad", ['{"version": 2, "entries": []}', '{"version": 1, "entries": [{"fingerprint": "nope"}]}', "not json"])
def test_bad_baseline_files_are_rejected_with_a_clear_message(client, bad):
    r = client.post("/scan", files={"file": ("a.zip", zip_of(VULN)), "baseline": ("b.json", bad)}, data={"consent": "true"})
    assert r.status_code == 400 and r.json()["detail"]


def test_rescan_carries_the_baseline_forward(client):
    scan = post_scan(client)
    f = next(x for x in scan["findings"] if x["check_id"] == "C6")
    client.patch(f"/scan/{scan['scan_id']}/findings/{f['id']}", json={"baseline": True})
    new = client.post("/rescan", files={"file": ("b.zip", zip_of(VULN))}, data={"consent": "true", "previous_scan_id": scan["scan_id"]}).json()
    assert next(x for x in new["findings"] if x["check_id"] == "C6")["suppressed"]


# ---------------------------------------------------------------- history
def test_history_records_trends_and_can_be_forgotten(client):
    first = post_scan(client, project_name="Trend")
    second = client.post("/rescan", files={"file": ("b.zip", zip_of(FIXED))}, data={"consent": "true", "previous_scan_id": first["scan_id"]}).json()
    rows = client.get("/history", params={"project": "Trend"}).json()
    assert [r["score"] for r in rows] == [first["score"], second["score"]] and rows[1]["score"] > rows[0]["score"]
    assert "findings" in rows[0] and "evidence" not in json.dumps(rows) and "code" not in rows[0]       # summaries only
    assert client.get("/history", params={"project": "Other"}).json() == []
    client.delete(f"/scan/{first['scan_id']}")
    assert [r["scan_id"] for r in client.get("/history").json()] == [second["scan_id"]]
    assert client.delete("/history").json()["cleared"] == 1 and client.get("/history").json() == []


# ---------------------------------------------------------------- Hindi
def test_hindi_text_exists_for_every_check():
    from app.rules import CHECKS
    hi = TestClient(app).get("/i18n/hi").json()
    assert {c.id for c in CHECKS} <= set(hi)
    for cid, t in hi.items():
        assert any("\u0900" <= ch <= "\u097f" for ch in t["explanation"] + t["rule"]), cid     # Devanagari script


# ---------------------------------------------------------------- SARIF, PR comment, CLI
def test_sarif_report_is_well_formed(client):
    scan = post_scan(client)
    r = client.get(f"/report/{scan['scan_id']}", params={"format": "sarif", "download": "true"})
    doc = r.json()
    assert r.headers["content-type"].startswith("application/sarif+json") and r.headers["content-disposition"].endswith('.sarif"')
    assert doc["version"] == "2.1.0" and doc["runs"][0]["tool"]["driver"]["name"] == "VibeAudit"
    rule_ids = {x["id"] for x in doc["runs"][0]["tool"]["driver"]["rules"]}
    results = doc["runs"][0]["results"]
    assert results and all(x["ruleId"] in rule_ids and x["level"] in {"error", "warning", "note"} for x in results)
    assert all(x["partialFingerprints"]["vibeaudit/v1"] and x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for x in results)
    assert not any(s in r.text for s in SECRETS)


def test_cli_formats_and_gates(tmp_path, capsys):
    from app.cli import main
    out = tmp_path / "r.sarif"
    assert main([str(VULN), "--format", "sarif", "--output", str(out)]) == 0
    assert json.loads(out.read_text())["version"] == "2.1.0"
    assert main([str(VULN), "--format", "pr-comment"]) == 0
    text = capsys.readouterr().out
    assert "VibeAudit security check" in text and "Human review recommended" in text and not any(s in text for s in SECRETS)
    assert main([str(VULN), "--fail-under", "50"]) == 1 and main([str(FIXED), "--fail-under", "90"]) == 0
    base = tmp_path / "base.json"
    scan = scan_folder(VULN)
    base.write_text(json.dumps({"version": 1, "entries": [{"fingerprint": f.fingerprint, "check_id": f.check_id, "file": f.file} for f in scan.findings]}))
    assert main([str(VULN), "--baseline", str(base), "--fail-on", "critical"]) == 0          # everything accepted -> gate passes


# ---------------------------------------------------------------- attack paths
def test_attack_paths_tell_plain_stories_without_attack_instructions(client):
    sid = post_scan(client)["scan_id"]
    paths = client.get(f"/scan/{sid}/attack-paths").json()
    assert {"anon-admin", "injection-open-door", "xss-session"} <= {p["id"] for p in paths}
    assert all(p["steps"] and p["break_it"] and p["finding_ids"] for p in paths)
    blob = json.dumps(paths).lower()
    assert not any(w in blob for w in ("payload", "' or 1=1", "<script", "union select"))
    fixed = client.post("/scan", files={"file": ("a.zip", zip_of(FIXED))}, data={"consent": "true"}).json()["scan_id"]
    assert client.get(f"/scan/{fixed}/attack-paths").json() == []


# ---------------------------------------------------------------- GitHub re-scan, Ask Gemini
def test_rescan_from_github_branch(client, monkeypatch):
    import app.main as m
    seen = {}

    async def fake_fetch(owner, repo, ref):
        seen["args"] = (owner, repo, ref)
        return zip_of(FIXED)
    monkeypatch.setattr(m, "fetch_repo_zip", fake_fetch)
    sid = post_scan(client)["scan_id"]
    body = {"previous_scan_id": sid, "repo_url": "https://github.com/acme/taskboard/tree/fix", "consent": True}
    assert client.post("/rescan/github", json={**body, "consent": False}).status_code == 400
    assert client.post("/rescan/github", json={**body, "repo_url": "https://evil.com/a/b"}).status_code == 400
    assert client.post("/rescan/github", json={**body, "previous_scan_id": "nope"}).status_code == 404
    r = client.post("/rescan/github", json=body).json()
    assert seen["args"] == ("acme", "taskboard", "fix") and r["comparison"]["delta"] > 40 and r["source_repo"] == "acme/taskboard"


def test_ask_about_a_finding(client, monkeypatch):
    scan = post_scan(client)
    sid, fid = scan["scan_id"], scan["findings"][0]["id"]
    url = f"/scan/{sid}/findings/{fid}/ask"
    assert client.post(url, json={"question": "why is this bad?"}).status_code == 503              # no key configured
    monkeypatch.setattr(config, "GEMINI_API_KEY", "fake")
    seen = {}

    async def fake_ask(f, q):
        seen["prompt"] = gemini_client.build_ask_prompt(f, q)
        return "Because anyone who can read the code can use it."
    monkeypatch.setattr(gemini_client, "ask", fake_ask)
    r = client.post(url, json={"question": "why is this bad?"})
    assert r.status_code == 200 and "anyone" in r.json()["answer"]
    assert not any(s in seen["prompt"] for s in SECRETS) and "untrusted" in seen["prompt"].lower()   # masked, and treated as data
    assert client.post(url, json={"question": "hi"}).status_code == 422
    assert client.post(f"/scan/{sid}/findings/F-99/ask", json={"question": "why is this bad?"}).status_code == 404

    async def broken(f, q):
        raise RuntimeError("boom")
    monkeypatch.setattr(gemini_client, "ask", broken)
    assert client.post(url, json={"question": "why is this bad?"}).status_code == 502


# ---------------------------------------------------------------- PDF export
def test_pdf_report_downloads_and_hides_secrets(client):
    sid = post_scan(client, project_name="TaskBoard")["scan_id"]
    r = client.get(f"/report/{sid}", params={"format": "pdf", "download": "true"})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf" and r.headers["content-disposition"].endswith('.pdf"')
    assert r.content.startswith(b"%PDF") and len(r.content) > 5000
    assert not any(s.encode() in r.content for s in SECRETS)
    assert b"TaskBoard" in r.content and b"Human review recommended" in r.content
    assert "pdf" in client.get(f"/report/{sid}", params={"format": "docx"}).json()["detail"]


def test_pdf_survives_unusual_characters(client):
    r = client.post("/scan/paste", json={"consent": True, "files": {"app.py": "x = '→ “quote” हिन्दी'  # " + "A" * 400 + "\nimport os\nos.system(input())\n"}})
    sid = r.json()["scan_id"]
    assert client.get(f"/report/{sid}", params={"format": "pdf"}).content.startswith(b"%PDF")


# ---------------------------------------------------------------- optional access code
def test_access_code_protects_everything_except_health_and_share_links(monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(config, "ACCESS_CODE", "s3cret-demo")
    c = TestClient(app)
    ok = ("anyone", "s3cret-demo")
    assert c.get("/").status_code == 401 and c.get("/").headers["www-authenticate"].startswith("Basic")
    assert c.get("/", auth=("a", "wrong")).status_code == 401 and c.get("/", auth=("a", "")).status_code == 401
    assert c.post("/scan", files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"}).status_code == 401
    assert c.get("/", auth=ok).status_code == 200 and c.get("/app.js", auth=ok).status_code == 200
    assert c.get("/health").json()["access_code_required"] is True                      # probes still work
    assert "x-content-type-options" in c.get("/").headers                               # even the 401 carries security headers
    sid = c.post("/scan", auth=ok, files={"file": ("a.zip", zip_of(VULN))}, data={"consent": "true"}).json()["scan_id"]
    tok = c.post(f"/scan/{sid}/share", auth=ok, json={"hours": 1}).json()["token"]
    assert c.get(f"/shared/{tok}").status_code == 200                                  # read-only link works without the code
    assert c.delete(f"/shared/{tok}").status_code == 401                               # but revoking needs the code
    assert c.delete(f"/shared/{tok}", auth=ok).status_code == 200
    assert c.get(f"/scan/{sid}").status_code == 401


def test_no_access_code_means_open_as_before(client):
    assert client.get("/").status_code == 200 and client.get("/health").json()["access_code_required"] is False


# ---------------------------------------------------------------- integration files
def test_github_action_files_are_valid_and_pass_our_own_workflow_check():
    yaml = pytest.importorskip("yaml")
    action = yaml.safe_load((ROOT / "integrations/github-action/action.yml").read_text())
    assert action["runs"]["using"] == "composite" and action["inputs"]
    wf = yaml.safe_load((ROOT / "integrations/github-action/example-workflow.yml").read_text())
    assert wf["permissions"]["contents"] == "read" and "jobs" in wf
    r = scan_files({".github/workflows/vibeaudit.yml": (ROOT / "integrations/github-action/example-workflow.yml").read_text()})
    assert [f for f in r.findings if f.check_id == "C16" and f.confidence == "high"] == []


def test_dockerfile_runs_as_non_root_and_compose_binds_to_localhost():
    r = scan_files({"Dockerfile": (ROOT / "Dockerfile").read_text()})
    assert [f.title for f in r.findings] == []
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "127.0.0.1:8000:8000" in compose
