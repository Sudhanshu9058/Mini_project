"""Pydantic data models shared by the whole backend."""
from typing import Literal, Optional
from pydantic import BaseModel, Field, computed_field

Confidence = Literal["low", "medium", "high"]
Verdict = Literal["confirmed", "needs_validation", "rejected"]
Band = Literal["Critical", "High", "Medium", "Low"]
AuthStatus = Literal["protected", "unprotected", "unknown"]


class Fix(BaseModel):
    before: str = ""
    after: str = ""
    steps: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str = ""
    check_id: str
    title: str
    file: str
    line: int
    evidence: str                       # always masked
    severity: int = Field(ge=1, le=5)
    confidence: Confidence
    risk: float = 0
    band: Band = "Low"
    verdict: Verdict = "confirmed"
    verdict_reason: str = ""
    explanation: str = ""
    fix: Fix = Field(default_factory=Fix)
    owasp_category: str = ""
    human_review: bool = True           # every finding needs a human look
    reviewed: bool = False
    user_override: bool = False
    ai_enriched: bool = False
    source: Literal["static", "live"] = "static"
    fingerprint: str = ""
    context: str = Field(default="", exclude=True)   # masked code context, never sent to clients
    status: Literal["open", "in_progress", "fixed", "accepted"] = "open"
    owner: str = ""
    suppressed: bool = False         # accepted via the baseline: listed, but not counted in the score
    is_test: bool = False            # finding located in a test or mock file
    patch: str = ""                  # unified diff for mechanical fixes (empty when no safe automatic fix exists)

    @computed_field
    @property
    def fix_prompt(self) -> str:
        """A ready-to-paste prompt for an AI coding assistant (evidence is already masked)."""
        why = self.explanation.split(". ")[0].rstrip(".")
        steps = " ".join(f"{n}. {s}" for n, s in enumerate(self.fix.steps, 1))
        loc = f"`{self.file}`" + (f" around line {self.line}" if self.line else "")
        return (f"Fix the security issue \"{self.title}\" in {loc} (OWASP {self.owasp_category}).\n"
                f"Problem: {why}.\nCurrent code (secrets masked):\n{self.evidence}\n"
                f"Do this: {steps or 'Apply the standard secure pattern for this issue.'}\n"
                "Keep the existing behavior and public routes, avoid new dependencies unless needed, "
                "and show only the changed code plus a two-sentence explanation.")

    @computed_field
    @property
    def issue_title(self) -> str:
        return f"[Security] {self.title} in {self.file}"

    @computed_field
    @property
    def issue_body(self) -> str:
        return (f"**Severity:** {self.band} (risk {self.risk})  \n**Location:** `{self.file}:{self.line}`  \n"
                f"**OWASP:** {self.owasp_category}  \n**Verdict:** {self.verdict}\n\n"
                f"### Evidence (secrets masked)\n```\n{self.evidence}\n```\n\n### Why it matters\n{self.explanation}\n\n"
                f"### Suggested fix\n```\n{self.fix.after}\n```\n" + "".join(f"- {s}\n" for s in self.fix.steps) +
                "\n_Found by VibeAudit. Human review recommended._")


class Endpoint(BaseModel):
    method: str
    path: str
    handler: str
    file: str
    line: int
    auth_status: AuthStatus
    ownership_check: Literal["yes", "no", "n/a"] = "n/a"
    public: bool = False
    notes: str = ""


class Counts(BaseModel):
    Critical: int = 0
    High: int = 0
    Medium: int = 0
    Low: int = 0


class Comparison(BaseModel):
    previous_scan_id: str
    old_score: int
    new_score: int
    delta: int
    resolved: list[Finding]
    new: list[Finding]
    unchanged_count: int


class BaselineEntry(BaseModel):
    fingerprint: str = Field(pattern=r"^[0-9a-f]{16}$")
    check_id: str = Field(max_length=8)
    file: str = Field(max_length=300)
    reason: str = Field(default="", max_length=200)
    added: str = Field(default="", max_length=40)


class Coverage(BaseModel):
    files_by_language: dict[str, int] = Field(default_factory=dict)
    skipped: dict[str, int] = Field(default_factory=dict)
    checks_run: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    total_lines: int = 0


class ScanResult(BaseModel):
    scan_id: str
    project_name: str
    status: Literal["enriching", "complete"] = "complete"
    created_at: str
    files_scanned: int
    score: int = 100
    rating: str = "Good"
    counts: Counts = Field(default_factory=Counts)
    findings: list[Finding] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)
    formula: str = ""
    notes: list[str] = Field(default_factory=list)
    live_checked: Optional[str] = None
    ai_status: str = "disabled"
    comparison: Optional[Comparison] = None
    generator: str = ""
    source_repo: str = ""
    source_path: str = ""
    coverage: Optional[Coverage] = None
    badges: list[str] = Field(default_factory=list)
    baseline: list[BaselineEntry] = Field(default_factory=list)
    patch: str = ""

    @computed_field
    @property
    def id(self) -> str:
        return self.scan_id

    @computed_field
    @property
    def score_details(self) -> dict:
        return {
            "score": self.score,
            "label": self.rating,
            "severity_counts": {
                "critical": self.counts.Critical,
                "high": self.counts.High,
                "medium": self.counts.Medium,
                "low": self.counts.Low,
            },
        }


class PasteScanRequest(BaseModel):
    project_name: str = "pasted-project"
    consent: bool = False
    files: dict[str, str]
    use_gemini: bool = True
    live_url: Optional[str] = None
    generator: str = ""
    baseline: Optional[dict] = None


class GithubScanRequest(BaseModel):
    repo_url: str = Field(max_length=300)
    project_name: str = ""
    consent: bool = False
    use_gemini: bool = True
    live_url: Optional[str] = None
    generator: str = ""
    baseline: Optional[dict] = None


class RescanGithubRequest(BaseModel):
    previous_scan_id: str
    repo_url: str = Field(max_length=300)
    consent: bool = False
    use_gemini: bool = True


class AskRequest(BaseModel):
    question: str = Field(min_length=3, max_length=300)


class WhatIf(BaseModel):
    fix_ids: list[str] = Field(default_factory=list, max_length=500)


class ShareRequest(BaseModel):
    hours: int = Field(default=2, ge=1, le=24)


class FindingPatch(BaseModel):
    reviewed: Optional[bool] = None
    status: Optional[Literal["open", "in_progress", "fixed", "accepted"]] = None
    owner: Optional[str] = Field(default=None, max_length=60)
    baseline: Optional[bool] = None
    baseline_reason: Optional[str] = Field(default=None, max_length=200)
    verdict: Optional[Verdict] = None
    verdict_reason: Optional[str] = Field(default=None, max_length=300)
