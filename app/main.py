"""VibeAudit API (FastAPI).

Run:  uvicorn app.main:app --reload --port 8000
"""
import asyncio
import base64
import hmac
import io
import json
import uuid
import zipfile
from datetime import datetime, timezone

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles

import segno

from . import __version__, baseline as baseline_mod, benchmark, config, gemini_client, history, report, starter_pack
from .attackpaths import attack_paths
from .autofix import apply_finding_fix, build_patches, restore_finding_backup
from .hi import HI
from .github import fetch_repo_zip, parse_repo_url
from .live_checks import run_live_checks, validate_target
from .loader import SourceFile, _decode, load_dict, load_folder, load_local_path, load_uploaded_files, load_zip
from .lessons import LESSONS
from .models import AskRequest, Comparison, FindingPatch, GithubScanRequest, PasteScanRequest, RescanGithubRequest, ScanResult, ShareRequest, WhatIf
from .owasp import owasp_map
from .rules import CHECKS
from .scanner import assign_ids, build_coverage, run_static_scan
from .scoring import FORMULA, badge_svg, finalize, fix_plan, score_of
from .store import STORE

app = FastAPI(title="VibeAudit", version=__version__,
              description="Authorized, non-destructive security auditor for AI-generated web apps.")
app.add_middleware(CORSMiddleware, allow_origins=config.ALLOWED_ORIGINS, allow_methods=["GET", "POST", "PATCH"],
                   allow_headers=["Content-Type"])
_TASKS: set[asyncio.Task] = set()
CONSENT_ERROR = "Please confirm that you own this application or are authorized to test it."


@app.middleware("http")
async def access_code(request, call_next):
    """Optional login for hosted demos: set VIBEAUDIT_ACCESS_CODE and the browser asks for it (any user name works).
    Health checks and read-only share links stay open, because share links are protected by their own secret token."""
    code = config.ACCESS_CODE
    if code:
        path = request.url.path
        open_route = path == "/health" or (request.method == "GET" and path.startswith("/shared/"))
        if not open_route:
            supplied = ""
            header = request.headers.get("authorization", "")
            if header.lower().startswith("basic "):
                try:
                    supplied = base64.b64decode(header[6:]).decode().partition(":")[2]
                except (ValueError, UnicodeDecodeError):
                    supplied = ""
            if not hmac.compare_digest(supplied.encode(), code.encode()):
                return Response("An access code is required.", status_code=401,
                                headers={"WWW-Authenticate": 'Basic realm="VibeAudit", charset="UTF-8"'})
    return await call_next(request)


@app.middleware("http")
async def security_headers(request, call_next):
    """Our own auditor should pass its own audit."""
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Cache-Control", "no-store")
    if not request.url.path.startswith(("/docs", "/openapi", "/redoc")):
        resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
    return resp


def _get(scan_id: str) -> ScanResult:
    scan = STORE.get(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found or expired. Scans are kept for one hour.")
    return scan


async def _read_baseline(file: UploadFile | None) -> dict | None:
    if file is None or not file.filename:
        return None
    raw = await file.read(200_001)
    if len(raw) > 200_000:
        raise HTTPException(400, "The baseline file is larger than 200 KB.")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise HTTPException(400, "The baseline file is not valid JSON.") from exc


async def _read_upload(file: UploadFile) -> bytes:
    data = bytearray()
    while chunk := await file.read(1024 * 1024):
        data += chunk
        if len(data) > config.MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"Upload is larger than {config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    return bytes(data)


async def _enrich(scan: ScanResult, triage: bool) -> None:
    try:
        stats = await gemini_client.enrich_findings(scan.findings, triage=triage, on_progress=lambda: finalize(scan))
        scan.ai_status = (f"done: {stats['enriched']}/{stats['total']} explained "
                          f"({stats['cached']} cached, {stats['failed']} used the static fallback)")
    except Exception:  # noqa: BLE001
        scan.ai_status = "failed: static explanations are shown"
    finally:
        finalize(scan)
        scan.status = "complete"
        history.record(scan)


def _clean_tag(s: str) -> str:
    return "".join(ch for ch in (s or "") if ch.isprintable()).strip()[:30]


async def _run_scan(files: list[SourceFile], load_notes: list[str], project_name: str,
                    use_gemini: bool, live_url: str | None, generator: str = "", source_repo: str = "",
                    baseline_raw: dict | None = None, ignore_tests: bool = False, source_path: str = "") -> ScanResult:
    if not files:
        raise HTTPException(400, "No scannable source files were found in the upload.")
    if live_url:
        try:
            validate_target(live_url)          # fail fast, before doing any work
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    try:
        entries = baseline_mod.parse_baseline(baseline_raw)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    findings, endpoints, notes = await run_in_threadpool(run_static_scan, files)
    scan = ScanResult(scan_id=uuid.uuid4().hex, project_name=project_name.strip()[:80] or "project",
                      created_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), files_scanned=len(files),
                      findings=findings, endpoints=endpoints, notes=list(load_notes) + notes,
                      generator=_clean_tag(generator), source_repo=source_repo, source_path=source_path)
    if live_url:
        live, msg = await run_live_checks(live_url, endpoints)
        assign_ids(live, len(scan.findings) + 1)
        scan.findings += live
        scan.live_checked = msg
    scan.baseline = entries
    if entries:
        n = baseline_mod.apply_baseline(scan.findings, entries)
        scan.notes.append(f"Baseline applied: {n} accepted finding(s) are listed but not counted.")
    if ignore_tests:
        test_count = 0
        for f in scan.findings:
            if getattr(f, "is_test", False):
                f.suppressed = True
                test_count += 1
        if test_count:
            scan.notes.append(f"Test files excluded: {test_count} finding(s) in test/mock files suppressed from scoring.")
    scan.patch = build_patches(files, scan.findings)
    scan.coverage = build_coverage(files, dict(getattr(load_notes, "skipped", {})), bool(scan.live_checked) and "Could not reach" not in scan.live_checked)
    finalize(scan)
    ai = use_gemini and gemini_client.available() and bool(scan.findings)
    scan.status = "enriching" if ai else "complete"
    scan.ai_status = "running" if ai else ("disabled: no GEMINI_API_KEY, static explanations used" if use_gemini else "disabled")
    STORE.put(scan)
    history.record(scan)
    if ai:
        task = asyncio.create_task(_enrich(scan, triage=True))
        _TASKS.add(task)
        task.add_done_callback(_TASKS.discard)
    return scan


@app.get("/health")
@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "access_code_required": bool(config.ACCESS_CODE), "gemini_configured": gemini_client.available(), "model": config.GEMINI_MODEL}


@app.get("/api/samples")
def get_samples():
    return [
        {"id": "taskboard", "name": "TaskBoard (Vulnerable Demo)", "description": "Intentionally vulnerable sample app"},
        {"id": "taskboard_fixed", "name": "TaskBoard (Fixed & Hardened)", "description": "Remediated version of TaskBoard"}
    ]


@app.get("/demo/{name}.zip")
def demo_zip(name: str):
    """Serve the bundled demo apps as ZIPs so the UI can scan them with one click."""
    if name not in {"taskboard", "taskboard_fixed"}:
        raise HTTPException(404, "Unknown demo project.")
    root, buf = config.DEMO_DIR / name, io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                z.write(p, f"{name}/{p.relative_to(root).as_posix()}")
    return Response(buf.getvalue(), media_type="application/zip")


@app.get("/checks")
def checks():
    return [{"id": c.id, "title": c.title, "severity": c.severity, "owasp": c.owasp, "kind": c.kind} for c in CHECKS]


@app.get("/scoring")
def scoring():
    return {"formula": FORMULA}


@app.post("/scan", response_model=ScanResult)
async def scan_zip(file: UploadFile | None = File(None),
                   files: list[UploadFile] | None = File(None),
                   folder_path: str | None = Form(None),
                   consent: bool = Form(False), project_name: str = Form("project"),
                   use_gemini: bool = Form(True), live_url: str | None = Form(None), generator: str = Form(""),
                   baseline: UploadFile | None = File(None), sample_id: str | None = Form(None),
                   website_url: str | None = Form(None),
                   ignore_tests: bool = Form(False)):
    if not consent:
        raise HTTPException(400, CONSENT_ERROR)
    live_url = live_url or website_url
    source_path = ""
    if files and any(getattr(f, "filename", None) for f in files):
        items = []
        for uf in files:
            fn = getattr(uf, "filename", None)
            if fn:
                items.append((fn, await _read_upload(uf)))
        files_loaded, notes = await run_in_threadpool(load_uploaded_files, items)
    elif folder_path and folder_path.strip():
        try:
            files_loaded, notes = await run_in_threadpool(load_local_path, folder_path)
            source_path = folder_path.strip()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    elif file is not None and getattr(file, "filename", None):
        raw = await _read_upload(file)
        if file.filename.lower().endswith(".zip"):
            try:
                files_loaded, notes = await run_in_threadpool(load_zip, raw)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        else:
            text = _decode(raw)
            if text is None:
                raise HTTPException(400, f"Binary or unreadable file: {file.filename}")
            files_loaded = [SourceFile(file.filename, text)]
            notes = [f"Scanned single file: {file.filename}"]
    elif sample_id:
        target = config.DEMO_DIR / sample_id
        if not target.is_dir():
            target_zip = config.BASE_DIR / "sample_zips" / f"{sample_id}.zip"
            if target_zip.is_file():
                files_loaded, notes = await run_in_threadpool(load_zip, target_zip.read_bytes())
            else:
                raise HTTPException(400, f"Sample '{sample_id}' not found.")
        else:
            files_loaded, notes = await run_in_threadpool(load_folder, str(target))
    elif website_url and website_url.strip():
        from backend.live_scanner import audit_website_url
        try:
            live_findings, endpoints, file_map = await asyncio.to_thread(audit_website_url, website_url.strip())
            files_loaded = [SourceFile(p, t) for p, t in file_map.items()] if file_map else [SourceFile("index.html", "<!-- live scan -->")]
            notes = [f"Live scan performed on {website_url.strip()}"]
            return await _run_scan(files_loaded, notes, project_name or f"Live: {website_url.strip()}",
                                   use_gemini, live_url, generator, baseline_raw=await _read_baseline(baseline),
                                   ignore_tests=ignore_tests)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    else:
        raise HTTPException(400, "Please upload a zip file or folder, enter a local folder path, or select a sample.")
    return await _run_scan(files_loaded, notes, project_name, use_gemini, live_url, generator,
                           baseline_raw=await _read_baseline(baseline), ignore_tests=ignore_tests,
                           source_path=source_path)


@app.post("/scan/paste", response_model=ScanResult)
async def scan_paste(body: PasteScanRequest):
    if not body.consent:
        raise HTTPException(400, CONSENT_ERROR)
    files, notes = load_dict(body.files)
    return await _run_scan(files, notes, body.project_name, body.use_gemini, body.live_url, body.generator, baseline_raw=body.baseline)


@app.post("/scan/github", response_model=ScanResult)
async def scan_github(body: GithubScanRequest):
    """Scan a public GitHub repository (downloaded as a ZIP from codeload.github.com, never cloned or executed)."""
    if not body.consent:
        raise HTTPException(400, CONSENT_ERROR)
    try:
        owner, repo, ref = parse_repo_url(body.repo_url)
        files, notes = await run_in_threadpool(load_zip, await fetch_repo_zip(owner, repo, ref))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    notes.insert(0, f"Source: github.com/{owner}/{repo} ({'default branch' if ref == 'HEAD' else ref}).")
    return await _run_scan(files, notes, body.project_name or repo, body.use_gemini, body.live_url, body.generator, f"{owner}/{repo}", body.baseline)


@app.get("/scan/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: str):
    return _get(scan_id)


@app.patch("/scan/{scan_id}/findings/{finding_id}", response_model=ScanResult)
def patch_finding(scan_id: str, finding_id: str, patch: FindingPatch):
    """Human review: mark reviewed or override the verdict. Overrides are never replaced by AI."""
    scan = _get(scan_id)
    f = next((x for x in scan.findings if x.id == finding_id), None)
    if not f:
        raise HTTPException(404, "Finding not found.")
    if patch.reviewed is not None:
        f.reviewed = patch.reviewed
    if patch.status is not None:
        f.status = patch.status
    if patch.owner is not None:
        f.owner = _clean_tag(patch.owner)
    if patch.baseline is True:
        baseline_mod.add_entry(scan, f, patch.baseline_reason or "Accepted by a reviewer")
    elif patch.baseline is False:
        baseline_mod.remove_entry(scan, f)
    if patch.verdict is not None:
        f.verdict, f.user_override = patch.verdict, True
        f.verdict_reason = patch.verdict_reason or "Verdict set by a human reviewer."
    finalize(scan)
    history.record(scan)
    return scan


@app.post("/scan/{scan_id}/findings/{finding_id}/apply-fix")
def apply_fix_endpoint(scan_id: str, finding_id: str):
    """Apply a finding's fix on disk (for local folder scans) after creating a .bak backup."""
    scan = _get(scan_id)
    f = next((x for x in scan.findings if x.id == finding_id), None)
    if not f:
        raise HTTPException(404, "Finding not found.")
    if not scan.source_path:
        raise HTTPException(400, "One-click Apply Fix is available for local folder scans. Use Copy/Download patch for ZIP or GitHub scans.")
    try:
        res = apply_finding_fix(scan.source_path, f)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    f.status = "fixed"
    f.reviewed = True
    finalize(scan)
    history.record(scan)
    return {"scan": scan, "applied": res}


@app.post("/scan/{scan_id}/findings/{finding_id}/undo-fix")
def undo_fix_endpoint(scan_id: str, finding_id: str):
    """Restore the .bak backup for a finding previously patched via apply-fix."""
    scan = _get(scan_id)
    f = next((x for x in scan.findings if x.id == finding_id), None)
    if not f:
        raise HTTPException(404, "Finding not found.")
    if not scan.source_path:
        raise HTTPException(400, "Undo Fix is only available for local folder scans.")
    try:
        res = restore_finding_backup(scan.source_path, f.file)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    f.status = "open"
    finalize(scan)
    history.record(scan)
    return {"scan": scan, "restored": res}


@app.post("/rescan", response_model=ScanResult)
async def rescan(previous_scan_id: str = Form(...), file: UploadFile = File(...), consent: bool = Form(False),
                 use_gemini: bool = Form(True)):
    """Scan a patched version and compare it with a previous scan (the before/after demo moment)."""
    if not consent:
        raise HTTPException(400, CONSENT_ERROR)
    old = _get(previous_scan_id)
    try:
        files, notes = await run_in_threadpool(load_zip, await _read_upload(file))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    new = await _run_scan(files, notes, old.project_name, use_gemini, None, old.generator, old.source_repo, baseline_mod.export(old))
    return _compare(old, new)


def _compare(old: ScanResult, new: ScanResult) -> ScanResult:
    old_fp = {f.fingerprint: f for f in old.findings if f.source == "static" and f.verdict != "rejected" and not f.suppressed}
    new_fp = {f.fingerprint: f for f in new.findings if f.verdict != "rejected" and not f.suppressed}
    new.comparison = Comparison(
        previous_scan_id=old.scan_id, old_score=old.score, new_score=new.score, delta=new.score - old.score,
        resolved=[f for k, f in old_fp.items() if k not in new_fp],
        new=[f for k, f in new_fp.items() if k not in old_fp],
        unchanged_count=len(set(old_fp) & set(new_fp)))
    finalize(new)                    # badges such as 'Score +N' depend on the comparison
    history.record(new)
    return new


@app.post("/rescan/github", response_model=ScanResult)
async def rescan_github(body: RescanGithubRequest):
    """Re-scan a branch or repository from GitHub and compare it with an earlier scan."""
    if not body.consent:
        raise HTTPException(400, CONSENT_ERROR)
    old = _get(body.previous_scan_id)
    try:
        owner, repo, ref = parse_repo_url(body.repo_url)
        files, notes = await run_in_threadpool(load_zip, await fetch_repo_zip(owner, repo, ref))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    notes.insert(0, f"Source: github.com/{owner}/{repo} ({'default branch' if ref == 'HEAD' else ref}).")
    new = await _run_scan(files, notes, old.project_name, body.use_gemini, None, old.generator, f"{owner}/{repo}", baseline_mod.export(old))
    return _compare(old, new)


@app.delete("/scan/{scan_id}")
def delete_scan(scan_id: str):
    """Privacy: forget a scan (and any share links) immediately."""
    if not STORE.delete(scan_id):
        raise HTTPException(404, "Scan not found or already deleted.")
    history.forget(scan_id)
    return {"deleted": True}


@app.get("/scans")
def list_scans():
    """Summaries of scans in this session (used by the 'Compare AI tools' view)."""
    return [{"scan_id": s.scan_id, "project_name": s.project_name, "generator": s.generator, "score": s.score, "rating": s.rating,
             "counts": s.counts, "findings": len(s.findings), "created_at": s.created_at, "source_repo": s.source_repo} for s in STORE.all()]


@app.get("/scan/{scan_id}/attack-paths")
def get_attack_paths(scan_id: str):
    return attack_paths(_get(scan_id).findings)


@app.get("/scan/{scan_id}/patch")
def get_patch(scan_id: str):
    scan = _get(scan_id)
    if not scan.patch:
        raise HTTPException(404, "No safe automatic fixes were generated for this scan.")
    return Response(scan.patch, media_type="text/x-diff; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="vibeaudit-fixes.patch"'})


@app.get("/scan/{scan_id}/baseline.json")
def get_baseline(scan_id: str):
    return Response(json.dumps(baseline_mod.export(_get(scan_id)), indent=1), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="vibeaudit-baseline.json"'})


@app.post("/scan/{scan_id}/findings/{finding_id}/ask")
async def ask_finding(scan_id: str, finding_id: str, body: AskRequest):
    """Ask Gemini a beginner question about one finding. Only that finding's masked snippet is sent."""
    scan = _get(scan_id)
    f = next((x for x in scan.findings if x.id == finding_id), None)
    if not f:
        raise HTTPException(404, "Finding not found.")
    if not gemini_client.available():
        raise HTTPException(503, "Gemini is not configured on this server (set GEMINI_API_KEY). The built-in explanation is still available.")
    try:
        return {"answer": await asyncio.wait_for(gemini_client.ask(f, body.question), config.GEMINI_TIMEOUT_S)}
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, "Gemini could not answer right now. The built-in explanation is still available.") from exc


@app.get("/history")
def get_history(project: str | None = None):
    """Score summaries from earlier sessions (no code or findings are kept)."""
    return history.listing(project)


@app.delete("/history")
def clear_history():
    return {"cleared": history.clear()}


@app.get("/i18n/hi")
def hindi():
    return {cid: {"explanation": e, "rule": r} for cid, (e, r) in HI.items()}


@app.get("/scan/{scan_id}/plan")
def get_plan(scan_id: str):
    return fix_plan(_get(scan_id).findings)


@app.post("/scan/{scan_id}/whatif")
def what_if(scan_id: str, body: WhatIf):
    scan = _get(scan_id)
    projected = score_of(scan.findings, frozenset(body.fix_ids))
    return {"current": scan.score, "projected": projected, "gain": projected - scan.score}


@app.get("/scan/{scan_id}/rules-file")
def rules_file(scan_id: str):
    return Response(report.to_agents_md(_get(scan_id)), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="AGENTS.md"'})


@app.get("/badge/{scan_id}.svg")
def badge(scan_id: str):
    scan = _get(scan_id)
    return Response(badge_svg("VibeAudit", scan.score), media_type="image/svg+xml",
                    headers={"Content-Disposition": f'attachment; filename="vibeaudit-badge-{scan.score}.svg"'})


@app.post("/scan/{scan_id}/share")
def create_share(scan_id: str, body: ShareRequest, request: Request):
    """Read-only report link that expires. Anyone with the link can read the (masked) report until it expires or is revoked."""
    _get(scan_id)
    token, exp = STORE.share(scan_id, body.hours)
    return {"token": token, "url": f"{str(request.base_url).rstrip('/')}/shared/{token}",
            "expires_at": datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}


def _shared(token: str) -> ScanResult:
    scan = STORE.shared(token)
    if not scan:
        raise HTTPException(404, "This share link has expired or was revoked.")
    return scan


@app.get("/shared/{token}")
def shared_report(token: str):
    return Response(report.to_html(_shared(token)), media_type="text/html; charset=utf-8",
                    headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


@app.get("/shared/{token}/qr.svg")
def shared_qr(token: str, request: Request):
    _shared(token)
    buf = io.BytesIO()
    segno.make(f"{str(request.base_url).rstrip('/')}/shared/{token}", error="m").save(buf, kind="svg", scale=6, border=2)
    return Response(buf.getvalue(), media_type="image/svg+xml")


@app.delete("/shared/{token}")
def revoke_share(token: str):
    if not STORE.revoke(token):
        raise HTTPException(404, "Share link not found.")
    return {"revoked": True}


@app.get("/lessons")
def lessons():
    return LESSONS


@app.get("/owasp")
def owasp():
    return owasp_map()


@app.get("/rules")
def rules():
    return [{"id": c.id, "title": c.title, "severity": c.severity, "owasp": c.owasp, "kind": c.kind, "explanation": c.explanation,
             "vulnerable": c.fix_before, "safe": c.fix_after, "steps": list(c.steps)} for c in CHECKS]


@app.get("/benchmark")
def get_benchmark():
    return benchmark.run_benchmark()


@app.get("/starter-pack.zip")
def get_starter_pack():
    return Response(starter_pack.build_zip(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="vibeaudit-starter-pack.zip"'})


@app.get("/report/{scan_id}")
def get_report(scan_id: str, format: str = "md", download: bool = False):
    scan = _get(scan_id)
    if format == "md":
        body, media = report.to_markdown(scan), "text/markdown; charset=utf-8"
    elif format == "html":
        body, media = report.to_html(scan), "text/html; charset=utf-8"
    elif format == "sarif":
        body, media = json.dumps(report.to_sarif(scan), indent=1), "application/sarif+json"
    elif format == "pdf":
        body, media = report.to_pdf(scan), "application/pdf"
    else:
        raise HTTPException(400, "format must be 'md', 'html', 'pdf' or 'sarif'.")
    headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="vibeaudit-{scan.scan_id[:8]}.{format}"'
    return Response(body, media_type=media, headers=headers)


if config.FRONTEND_DIR.is_dir():          # optional: serve the UI from the same server
    app.mount("/static", StaticFiles(directory=config.FRONTEND_DIR), name="static")
    app.mount("/", StaticFiles(directory=config.FRONTEND_DIR, html=True), name="ui")
