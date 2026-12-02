"""Explainable scoring: risk = severity x confidence; score = 100 - capped penalties."""
from collections import defaultdict

CONFIDENCE = {"low": 0.4, "medium": 0.7, "high": 1.0}
PENALTY_FACTOR = 1.0          # penalty points per risk point
PER_CHECK_CAP = 15            # one noisy check cannot take more than this many points

FORMULA = (
    "risk = severity (1-5) x confidence (low 0.4, medium 0.7, high 1.0). "
    "Bands: Critical >= 4, High >= 3, Medium >= 2, otherwise Low. "
    f"Penalty = risk x {PENALTY_FACTOR} (needs_validation counts half, rejected counts zero, reviewed findings still count). "
    f"Each check can remove at most {PER_CHECK_CAP} points. Score = 100 - total penalty, minimum 0."
)


def risk_of(severity: int, confidence: str) -> float:
    return round(severity * CONFIDENCE[confidence], 2)


def band_of(risk: float) -> str:
    return "Critical" if risk >= 4 else "High" if risk >= 3 else "Medium" if risk >= 2 else "Low"


def penalty_of(f) -> float:
    if f.verdict == "rejected" or f.suppressed:
        return 0.0
    return f.risk * PENALTY_FACTOR * (0.5 if f.verdict == "needs_validation" else 1.0)


def rating_of(score: int) -> str:
    return "Good" if score >= 85 else "Fair" if score >= 60 else "Poor"


def score_of(findings, exclude=frozenset()) -> int:
    per_check = defaultdict(float)
    for f in findings:
        if f.id not in exclude:
            per_check[f.check_id] += penalty_of(f)
    return max(0, round(100 - sum(min(v, PER_CHECK_CAP) for v in per_check.values())))


def fix_plan(findings) -> dict:
    """Greedy fix order. The unit is 'all findings of one check', because the per-check cap means fixing one of
    many occurrences may gain nothing until the whole group is fixed."""
    groups: dict[str, list] = defaultdict(list)
    for f in findings:
        if f.verdict != "rejected" and not f.suppressed:
            groups[f.check_id].append(f)
    current = start = score_of(findings)
    fixed: set[str] = set()
    items = []
    while groups:
        best = max(groups, key=lambda c: (score_of(findings, fixed | {f.id for f in groups[c]}), -min(f.severity for f in groups[c])))
        members = groups.pop(best)
        fixed |= {f.id for f in members}
        after = score_of(findings, fixed)
        items.append({"check_id": best, "title": members[0].title, "count": len(members), "finding_ids": [f.id for f in members],
                      "locations": [f"{f.file}:{f.line}" for f in members][:6], "gain": after - current, "score_after": after})
        current = after
    return {"current": start, "final": current, "items": items}


def badges_for(result) -> list[str]:
    live = [f for f in result.findings if f.verdict != "rejected" and not f.suppressed]
    out = []
    if not live:
        out.append("Clean scan")
    elif result.counts.Critical == 0:
        out.append("Zero Criticals")
    if live and all(f.reviewed for f in live):
        out.append("All reviewed")
    if result.comparison and result.comparison.delta >= 20:
        out.append(f"Score +{result.comparison.delta}")
    if result.endpoints and not any(f.check_id == "C9" for f in live):
        out.append("Routes locked down")
    if result.files_scanned and not any(f.check_id == "C1" for f in live):
        out.append("Secrets safe")
    return out


def badge_svg(label: str, score: int) -> str:
    color = "#1B7F4B" if score >= 85 else "#B7791F" if score >= 60 else "#B42318"
    right = f"{score}/100"
    lw, rw = 8 * len(label) + 14, 8 * len(right) + 14
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + rw}" height="22" role="img" aria-label="{label}: {right}">'
            f'<rect width="{lw}" height="22" fill="#2B2118"/><rect x="{lw}" width="{rw}" height="22" fill="{color}"/>'
            f'<g fill="#fff" font-family="Verdana,sans-serif" font-size="12" text-anchor="middle">'
            f'<text x="{lw / 2}" y="15">{label}</text><text x="{lw + rw / 2}" y="15">{right}</text></g></svg>')


def finalize(result) -> None:
    """Recompute risk, bands, counts, score and rating in place."""
    per_check = defaultdict(float)
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in result.findings:
        f.risk = risk_of(f.severity, f.confidence)
        f.band = band_of(f.risk)
        per_check[f.check_id] += penalty_of(f)
        if f.verdict != "rejected" and not f.suppressed:
            counts[f.band] += 1
    result.counts = type(result.counts)(**counts)
    result.score = max(0, round(100 - sum(min(v, PER_CHECK_CAP) for v in per_check.values())))
    result.rating = rating_of(result.score)
    result.formula = FORMULA
    result.badges = badges_for(result)
