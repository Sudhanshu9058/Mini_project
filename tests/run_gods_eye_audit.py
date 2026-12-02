import sys
import os
import time
import json
from pathlib import Path
from collections import Counter

# Ensure workspace root is in sys.path
root_dir = Path(__file__).resolve().parent.parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

from app.loader import load_folder
from app.scanner import run_static_scan
from app.scoring import finalize
from app.models import ScanResult
from app.attackpaths import attack_paths
from app import gemini_client, report

def run_audit(target_dir: str):
    print(f"=== Starting VibeAudit on: {target_dir} ===")
    t0 = time.time()
    
    # 1. Load files
    files, notes = load_folder(target_dir)
    load_time = time.time() - t0
    print(f"[1/5] Loaded {len(files)} source files in {load_time:.2f}s (node_modules & build dirs skipped)")
    
    # 2. Run deterministic static checks
    t1 = time.time()
    findings, endpoints, more_notes = run_static_scan(files)
    scan_time = time.time() - t1
    print(f"[2/5] Static analysis completed in {scan_time:.2f}s")
    print(f"      Total raw findings detected: {len(findings)}")
    print(f"      Discovered endpoints: {len(endpoints)}")
    
    # 3. Finalize score & metrics
    scan = ScanResult(
        scan_id="gev-live-audit",
        project_name="GODS EYE VIEW",
        created_at=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        files_scanned=len(files),
        findings=findings,
        endpoints=endpoints,
        notes=list(notes) + more_notes
    )
    finalize(scan)
    print(f"[3/5] Security score calculated: {scan.score}/100 ({scan.rating})")
    print(f"      Counts: Critical={scan.counts.Critical}, High={scan.counts.High}, Medium={scan.counts.Medium}, Low={scan.counts.Low}")
    
    # 4. Attack Paths
    paths = attack_paths(scan.findings)
    print(f"[4/5] Chained attack paths identified: {len(paths)}")
    
    # 5. Gemini AI Live Test on top findings
    print("[5/5] Testing Gemini AI enrichment on top critical finding...")
    if gemini_client.available() and scan.findings:
        top_finding = scan.findings[0]
        try:
            import asyncio
            async def test_ai():
                res = await gemini_client._call(top_finding)
                print(f"      Gemini AI Verdict: {res.verdict}")
                print(f"      Gemini AI Explanation: {res.explanation[:120]}...")
                answer = await gemini_client.ask(top_finding, "How should developers address this issue?")
                print(f"      Gemini AI 'Ask' Answer: {answer[:120]}...")
            asyncio.run(test_ai())
        except Exception as e:
            print(f"      AI enrichment note: {e}")
            
    # Save reports
    md_content = report.to_markdown(scan)
    html_content = report.to_html(scan)
    
    report_md_path = os.path.join(target_dir, "VIBEAUDIT_REPORT.md")
    try:
        with open(report_md_path, "w", encoding="utf-8") as f:
            f.write(md_content)
        print(f"      Report written to target: {report_md_path}")
    except Exception as e:
        print(f"      Could not write to {report_md_path}: {e}")
        
    local_md = os.path.join(str(root_dir), "report_gods_eye_view.md")
    with open(local_md, "w", encoding="utf-8") as f:
        f.write(md_content)
    print(f"      Local markdown report updated: {local_md}")
    
    local_html = os.path.join(str(root_dir), "report_gods_eye_view.html")
    with open(local_html, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"      Local HTML report updated: {local_html}")

    # Analysis breakdown
    test_findings = [f for f in scan.findings if '.test.' in f.file or 'fixtures' in f.file or 'test/' in f.file or 'tests/' in f.file]
    prod_findings = [f for f in scan.findings if f not in test_findings]
    
    print("\n=== Audit Summary ===")
    print(f"Project: GODS EYE VIEW")
    print(f"Files Scanned: {len(files)}")
    print(f"Overall Security Score: {scan.score}/100 ({scan.rating})")
    print(f"Total Findings: {len(scan.findings)}")
    print(f"  - Production Code Findings: {len(prod_findings)}")
    print(f"  - Test / Fixture Findings:   {len(test_findings)}")
    
    by_check = Counter(f.check_id for f in scan.findings)
    print("Top Check Categories:")
    for cid, cnt in by_check.most_common(5):
        sample = next(f for f in scan.findings if f.check_id == cid)
        print(f"  - {cid}: {sample.title} ({cnt} occurrences)")

    print("\nAudit completed with 100% success!")

if __name__ == "__main__":
    run_audit(r"E:\GODS EYE VIEW")
