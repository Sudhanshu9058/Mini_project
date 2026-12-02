"""C17: known vulnerable dependencies, from requirements*.txt and package.json, using a bundled advisory list."""
import json
import re
from functools import lru_cache
from pathlib import Path

from .common import Match
from .loader import SourceFile

_DATA = Path(__file__).parent / "data" / "advisories.json"


@lru_cache(maxsize=1)
def load_advisories() -> list[dict]:
    return json.loads(_DATA.read_text())["advisories"]


def parse_version(s: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", re.split(r"[+\-]", s.strip())[0])][:4]
    return tuple(nums + [0] * (4 - len(nums))) if nums else (0, 0, 0, 0)


def affected(version: str, adv: dict) -> bool:
    v = parse_version(version)
    return parse_version(adv["introduced"]) <= v < parse_version(adv["fixed"])


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(==|~=|>=|<=|>|<|===)\s*([0-9][^\s,;#]*)")


def _requirements(f: SourceFile):
    for i, line in enumerate(f.lines, 1):
        m = _REQ.match(line)
        if m and not line.lstrip().startswith(("#", "-")):
            op = m.group(2)
            yield i, _norm(m.group(1)), m.group(3), ("high" if op in ("==", "===") else "low"), line.strip()


def _package_json(f: SourceFile):
    try:
        data = json.loads(f.text)
    except ValueError:
        return
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            m = re.match(r"^\s*([\^~]|>=|=)?\s*v?(\d+(?:\.\d+){0,2})", str(spec))
            if not m:
                continue
            line = next((i for i, ln in enumerate(f.lines, 1) if f'"{name}"' in ln), 1)
            conf = "high" if not m.group(1) else "medium" if m.group(1) in ("^", "~") else "low"
            yield line, name.lower(), m.group(2), conf, f'"{name}": "{spec}"'


def detect_dependencies(f: SourceFile) -> list[Match]:
    name = f.name.lower()
    if re.fullmatch(r"requirements[\w.\-]*\.txt", name):
        eco, rows = "pypi", _requirements(f)
    elif name == "package.json":
        eco, rows = "npm", _package_json(f)
    else:
        return []
    out = []
    for line, pkg, version, conf, snippet in rows:
        hits = [a for a in load_advisories() if a["eco"] == eco and a["pkg"] == pkg and affected(version, a)]
        if not hits:
            continue
        worst = max(hits, key=lambda a: a["severity"])
        ids = sorted({a["id"] for a in hits})
        fixed = max((a["fixed"] for a in hits), key=parse_version)
        extra = f" (+{len(ids) - 1} more)" if len(ids) > 1 else ""
        pin = "==" if eco == "pypi" else ""
        out.append(Match(
            line, snippet, conf, f"{worst['id']}{extra}: {worst['summary']}. Fixed in {fixed}.", worst["severity"],
            explanation=f"{pkg} {version} has publicly known vulnerabilities ({', '.join(ids)}). {worst['summary']}. "
                        f"Attackers scan for outdated versions automatically.",
            fix_before=snippet, fix_after=(f"{pkg}>={fixed}" if eco == "pypi" else f'"{pkg}": "^{fixed}"'),
            steps=[f"Upgrade {pkg} to {fixed} or later.", "Run your tests after upgrading.",
                   "Use pip-audit or npm audit for a complete check; this list is a small sample."]))
    return out
