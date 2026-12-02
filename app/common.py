"""Small shared types (kept separate to avoid import cycles)."""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Match:
    line: int
    snippet: str
    confidence: str
    note: str = ""
    severity: Optional[int] = None
    explanation: str = ""          # optional override of the check's static explanation
    fix_before: str = ""
    fix_after: str = ""
    steps: list = field(default_factory=list)
