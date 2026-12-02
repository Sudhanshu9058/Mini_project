"""Baseline (ignore list): accepted-risk findings that stay listed but do not count against the score.

File format (JSON): {"version": 1, "entries": [{"fingerprint", "check_id", "file", "reason", "added"}]}
Fingerprints ignore line numbers, so an accepted finding stays accepted when code moves.
"""
from datetime import datetime, timezone

from pydantic import ValidationError

from .models import BaselineEntry

MAX_ENTRIES = 1000


def parse_baseline(raw: dict | None) -> list[BaselineEntry]:
    """Validate an uploaded baseline. Raises ValueError with a friendly message on bad input."""
    if not raw:
        return []
    if not isinstance(raw, dict) or raw.get("version") != 1 or not isinstance(raw.get("entries"), list):
        raise ValueError("The baseline file must look like {\"version\": 1, \"entries\": [...]}.")
    if len(raw["entries"]) > MAX_ENTRIES:
        raise ValueError(f"A baseline can hold at most {MAX_ENTRIES} entries.")
    try:
        return [BaselineEntry(**e) for e in raw["entries"]]
    except (ValidationError, TypeError) as exc:
        raise ValueError("The baseline file has an entry with a missing or invalid field.") from exc


def apply_baseline(findings, entries: list[BaselineEntry]) -> int:
    """Mark matching findings as suppressed. Returns how many matched."""
    index = {e.fingerprint: e for e in entries}
    n = 0
    for f in findings:
        e = index.get(f.fingerprint)
        if e:
            f.suppressed, f.status = True, "accepted"
            f.verdict_reason = (f.verdict_reason + " " if f.verdict_reason else "") + f"Accepted in the baseline: {e.reason or 'no reason given'}."
            n += 1
    return n


def add_entry(scan, finding, reason: str) -> None:
    if any(e.fingerprint == finding.fingerprint for e in scan.baseline):
        return
    scan.baseline.append(BaselineEntry(fingerprint=finding.fingerprint, check_id=finding.check_id, file=finding.file,
                                       reason=reason[:200], added=datetime.now(timezone.utc).strftime("%Y-%m-%d")))
    finding.suppressed, finding.status = True, "accepted"


def remove_entry(scan, finding) -> None:
    scan.baseline = [e for e in scan.baseline if e.fingerprint != finding.fingerprint]
    finding.suppressed = False
    if finding.status == "accepted":
        finding.status = "open"


def export(scan) -> dict:
    return {"version": 1, "entries": [e.model_dump() for e in scan.baseline]}
