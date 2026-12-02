"""Mechanical, line-local auto-fixes that are safe to suggest as a patch (review before applying).

Only changes that keep the code's meaning are generated. Anything that needs judgment (SQL, password hashing, CORS origins,
secrets) is left to the suggested-fix text. Source code is not stored: patches are computed during the scan.
"""
import difflib
import re
from pathlib import Path

from .masking import mask_text

IMPORT_RE = {"import os": r"^\s*import os\b", "import ast": r"^\s*import ast\b"}


def fix_line(check: str, line: str):
    """Return (new_line, import_needed or None), or None when there is no safe automatic fix."""
    new, imp = line, None
    if check == "C5" and re.search(r"(?<![\w.])eval\(", line) and "literal_eval" not in line:
        new, imp = re.sub(r"(?<![\w.])eval\(", "ast.literal_eval(", line), "import ast"
    elif check == "C6":
        if re.search(r"\bdebug\s*=\s*True\b", line):
            new, imp = re.sub(r"\bdebug\s*=\s*True\b", 'debug=os.environ.get("FLASK_DEBUG") == "1"', line), "import os"
        elif re.match(r"\s*DEBUG\s*=\s*True\b", line):
            new, imp = re.sub(r"DEBUG\s*=\s*True\b", 'DEBUG = os.environ.get("DEBUG") == "1"', line), "import os"
    elif check == "C7":
        new = re.sub(r"(SESSION_COOKIE_(?:HTTPONLY|SECURE)[\"'\]\s=:]*)False", r"\1True", line)
        new = re.sub(r"(httponly\s*[=:]\s*)(False|false)", lambda m: m.group(1) + ("True" if m.group(2) == "False" else "true"), new, flags=re.I)
        new = re.sub(r"(\bsecure\s*:\s*)false\b", r"\1true", new, flags=re.I)
    elif check == "C15":
        new = re.sub(r"verify\s*=\s*False", "verify=True", line)
        new = re.sub(r"(rejectUnauthorized\s*:\s*)false", r"\1true", new)
    elif check == "C3":
        if re.search(r"\|\s*safe\b", line):
            new = re.sub(r"\s*\|\s*safe\b", "", line)
        elif re.search(r"\.innerHTML\s*=", line) and "<" not in line:
            new = line.replace(".innerHTML", ".textContent")
    return (new, imp) if new != line else None


def _insert_import(lines: list[str], imp: str) -> None:
    if any(re.match(IMPORT_RE[imp], ln) for ln in lines):
        return
    at = next((i for i, ln in enumerate(lines[:60]) if re.match(r"\s*(import|from)\s", ln)), 1 if lines and lines[0].startswith("#!") else 0)
    lines.insert(at, imp)


def _diff(path: str, old: list[str], new: list[str]) -> str:
    d = difflib.unified_diff(old, new, f"a/{path}", f"b/{path}", lineterm="", n=3)
    return "\n".join(mask_text(x) if not x.startswith(("---", "+++", "@@")) else x for x in d)


def build_patches(files, findings) -> str:
    """Fill finding.patch for each fixable finding and return one combined patch for the whole project."""
    by = {f.path: f for f in files}
    per_file: dict[str, list] = {}
    for fd in findings:
        src = by.get(fd.file)
        if not src or fd.verdict == "rejected" or not (0 < fd.line <= len(src.lines)):
            continue
        res = fix_line(fd.check_id, src.lines[fd.line - 1])
        if res:
            per_file.setdefault(fd.file, []).append((fd, res))
            old = list(src.lines)
            new = list(old)
            new[fd.line - 1] = res[0]
            if res[1]:
                _insert_import(new, res[1])
            fd.patch = _diff(fd.file, old, new)
    parts = []
    for path, items in sorted(per_file.items()):
        old = list(by[path].lines)
        new = list(old)
        imports = set()
        for fd, (line, imp) in items:
            new[fd.line - 1] = line
            if imp:
                imports.add(imp)
        for imp in sorted(imports):
            _insert_import(new, imp)
        parts.append(_diff(path, old, new))
    return "\n".join(p for p in parts if p) + ("\n" if parts else "")


def _safe_target(root_dir: str, rel_file: str) -> Path:
    """Resolve rel_file strictly inside root_dir to prevent path traversal."""
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise ValueError("Source folder no longer exists on disk.")
    target = (root / rel_file).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError(f"Invalid or missing target file: {rel_file}")
    return target


def apply_finding_fix(root_dir: str, finding) -> dict:
    """Apply a finding's fix safely on disk after creating a .bak backup."""
    target = _safe_target(root_dir, finding.file)
    original = target.read_text(encoding="utf-8")
    lines = original.splitlines(keepends=True)
    updated: str | None = None

    # Prefer deterministic line-level mechanical fix when applicable
    if 0 < finding.line <= len(lines):
        raw_line = lines[finding.line - 1]
        ending = "\n" if raw_line.endswith("\n") else ""
        stripped = raw_line.rstrip("\r\n")
        res = fix_line(finding.check_id, stripped)
        if res:
            new_line, imp = res
            new_lines = list(lines)
            new_lines[finding.line - 1] = new_line + ending
            if imp:
                plain = [ln.rstrip("\r\n") for ln in new_lines]
                _insert_import(plain, imp)
                if len(plain) > len(new_lines):
                    new_lines = [ln + "\n" for ln in plain[:-1]] + [plain[-1] + (ending if new_lines[-1].endswith("\n") else "")]
            updated = "".join(new_lines)

    # Fallback to exact before -> after replacement when available
    if updated is None and finding.fix.before and finding.fix.after and finding.fix.before != finding.fix.after:
        if finding.fix.before in original:
            updated = original.replace(finding.fix.before, finding.fix.after, 1)

    if updated is None or updated == original:
        raise ValueError("No applicable automatic code replacement matched the current file.")

    backup = target.with_name(target.name + ".bak")
    if not backup.exists():
        backup.write_text(original, encoding="utf-8")
    target.write_text(updated, encoding="utf-8")
    return {"applied": True, "file": finding.file, "backup": backup.name}


def restore_finding_backup(root_dir: str, rel_file: str) -> dict:
    """Restore a file from its .bak backup created by apply_finding_fix."""
    target = _safe_target(root_dir, rel_file)
    backup = target.with_name(target.name + ".bak")
    if not backup.is_file():
        raise ValueError(f"No backup file found for {rel_file}.")
    target.write_text(backup.read_text(encoding="utf-8"), encoding="utf-8")
    return {"restored": True, "file": rel_file, "backup": backup.name}
