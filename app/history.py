"""Score history across sessions. Stores SUMMARIES only (score, counts, project, AI tag, time), never code or findings."""
import json
from datetime import datetime, timezone

from . import config

MAX_RECORDS = 500


def _load() -> list[dict]:
    try:
        return json.loads(config.HISTORY_FILE.read_text())
    except (OSError, ValueError):
        return []


def _save(rows: list[dict]) -> None:
    try:
        config.HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.HISTORY_FILE.write_text(json.dumps(rows[-MAX_RECORDS:]))
    except OSError:
        pass


def record(scan) -> None:
    """Insert or update the summary of a scan."""
    rows = _load()
    row = {"scan_id": scan.scan_id, "project": scan.project_name, "generator": scan.generator, "score": scan.score,
           "counts": scan.counts.model_dump(), "findings": len([f for f in scan.findings if f.verdict != "rejected" and not f.suppressed]),
           "at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")}
    for i, r in enumerate(rows):
        if r["scan_id"] == scan.scan_id:
            row["at"] = r["at"]
            rows[i] = row
            break
    else:
        rows.append(row)
    _save(rows)


def listing(project: str | None = None) -> list[dict]:
    return [r for r in _load() if not project or r["project"] == project]


def forget(scan_id: str) -> None:
    _save([r for r in _load() if r["scan_id"] != scan_id])


def clear() -> int:
    n = len(_load())
    _save([])
    return n
