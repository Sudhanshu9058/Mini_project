"""Command-line scan with CI-friendly output and exit codes.

  python -m app.cli PATH [--format text|json|sarif|markdown|pr-comment] [--output FILE]
                         [--baseline FILE] [--fail-under SCORE] [--fail-on critical|high]
Exit code 1 when the gate fails, 0 otherwise, 2 for bad usage.
"""
import argparse
import json
import sys

from . import report
from .baseline import apply_baseline, parse_baseline
from .loader import load_folder, load_zip
from .models import ScanResult
from .scanner import run_static_scan
from .scoring import finalize


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vibeaudit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="project folder or .zip")
    ap.add_argument("--json", action="store_true", help="same as --format json")
    ap.add_argument("--format", choices=["text", "json", "sarif", "markdown", "pr-comment"], default="text")
    ap.add_argument("--output", metavar="FILE", help="write the result to FILE instead of the terminal")
    ap.add_argument("--baseline", metavar="FILE", help="a baseline JSON of accepted findings")
    ap.add_argument("--fail-under", type=int, metavar="SCORE", help="exit 1 if the score is below SCORE")
    ap.add_argument("--fail-on", choices=["critical", "high"], help="exit 1 if any finding at this band or worse remains")
    ap.add_argument("--ignore-tests", action="store_true", help="exclude test and mock files from penalty and final report")
    try:
        args = ap.parse_args(argv)
    except SystemExit:
        return 2
    files, notes = load_zip(open(args.target, "rb").read()) if args.target.endswith(".zip") else load_folder(args.target)
    findings, endpoints, more = run_static_scan(files)
    scan = ScanResult(scan_id="cli", project_name=args.target, created_at="", files_scanned=len(files),
                      findings=findings, endpoints=endpoints, notes=list(notes) + more)
    if args.ignore_tests:
        test_cnt = 0
        for f in scan.findings:
            if getattr(f, "is_test", False):
                f.suppressed = True
                test_cnt += 1
        if test_cnt:
            scan.notes.append(f"Excluded {test_cnt} finding(s) in test/mock files from scoring.")
    if args.baseline:
        try:
            entries = parse_baseline(json.load(open(args.baseline)))
        except (OSError, ValueError) as exc:
            print(f"Cannot use the baseline: {exc}", file=sys.stderr)
            return 2
        scan.baseline = entries
        apply_baseline(scan.findings, entries)
    finalize(scan)
    fmt = "json" if args.json else args.format
    if fmt == "text":
        body = f"Score {scan.score}/100 ({scan.rating}) · {scan.counts.model_dump()}\n" + "\n".join(
            f"{f.id} [{f.band:8}] {f.check_id:3} {f.file}:{f.line}  {f.title}  ({f.verdict}{', accepted' if f.suppressed else ''})" for f in findings)
    elif fmt == "json":
        body = scan.model_dump_json(indent=2)
    elif fmt == "sarif":
        body = json.dumps(report.to_sarif(scan), indent=1)
    elif fmt == "markdown":
        body = report.to_markdown(scan)
    else:
        body = report.to_pr_comment(scan)
    if args.output:
        open(args.output, "w").write(body + "\n")
    else:
        print(body)
    bad = [f for f in findings if f.verdict != "rejected" and not f.suppressed]
    reasons = []
    if args.fail_under is not None and scan.score < args.fail_under:
        reasons.append(f"score {scan.score} is below {args.fail_under}")
    if args.fail_on:
        worst = {"critical": {"Critical"}, "high": {"Critical", "High"}}[args.fail_on]
        n = sum(f.band in worst for f in bad)
        if n:
            reasons.append(f"{n} finding(s) at {args.fail_on} or worse")
    if reasons:
        print("GATE FAILED: " + "; ".join(reasons), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
