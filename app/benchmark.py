"""Measured results on the bundled demo apps, computed live so the numbers can never go stale."""
import json
from functools import lru_cache

from . import config
from .loader import load_folder
from .models import ScanResult
from .scanner import run_static_scan
from .scoring import finalize


def _scan(name: str) -> ScanResult:
    files, notes = load_folder(str(config.DEMO_DIR / name))
    findings, endpoints, more = run_static_scan(files)
    r = ScanResult(scan_id=name, project_name=name, created_at="", files_scanned=len(files), findings=findings, endpoints=endpoints)
    finalize(r)
    return r


@lru_cache(maxsize=1)
def run_benchmark() -> dict:
    truth = json.loads((config.DEMO_DIR / "ground_truth.json").read_text())
    bad, good = _scan("taskboard"), _scan("taskboard_fixed")
    rows = []
    for t in truth:
        hit = any(f.check_id == t["check"] and f.file == t["file"] and t["contains"].lower() in f.evidence.lower() for f in bad.findings)
        rows.append({**t, "detected": hit})
    found = sum(r["detected"] for r in rows)
    return {"planted": len(rows), "detected": found, "recall_percent": round(100 * found / len(rows)),
            "vulnerable_score": bad.score, "vulnerable_findings": len(bad.findings),
            "fixed_score": good.score, "fixed_findings": len(good.findings), "false_alarms_on_fixed": len(good.findings),
            "rows": rows, "note": "Measured on the bundled TaskBoard demo apps, which were written to contain these flaws. "
                                  "Real projects are noisier, so treat this as a sanity check, not a guarantee."}
