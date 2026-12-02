"""Safe project loading. Uploaded code is only ever READ as text, never imported or executed."""
import io
import os
import posixpath
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field

from . import config


class LoadNotes(list):
    """List of human-readable notes that also carries counts of why files were skipped."""
    def __init__(self, items=()):
        super().__init__(items)
        self.skipped: Counter = Counter()


@dataclass
class SourceFile:
    path: str
    text: str
    lines: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.lines:
            self.lines = self.text.splitlines()

    @property
    def name(self) -> str:
        return posixpath.basename(self.path)

    @property
    def ext(self) -> str:
        n = self.name.lower()
        return ".env" if n.startswith(".env") else posixpath.splitext(n)[1]


def _clean(name: str) -> str | None:
    """Normalise an archive path and reject traversal (zip-slip) attempts."""
    p = posixpath.normpath(name.replace("\\", "/")).lstrip("/")
    if p in ("", ".", "..") or p.startswith("../") or "/../" in p:
        return None
    return p


def _reason(path: str) -> str | None:
    """Why a path is skipped, or None if it should be scanned."""
    parts = path.split("/")
    if any(d in config.SKIP_DIRS for d in parts[:-1]):
        return "dependency or build folder"
    name = parts[-1]
    if name in config.SKIP_FILES:
        return "lock file"
    if name in config.SCAN_FILENAMES or name.startswith("Dockerfile") or re.fullmatch(r"requirements[\w.\-]*\.txt", name.lower()):
        return None
    low = name.lower()
    ext = ".env" if low.startswith(".env") else posixpath.splitext(low)[1]
    return None if ext in config.SCAN_EXTS else "unsupported file type"


def _wanted(path: str) -> bool:
    return _reason(path) is None


def _strip_common_root(files: list[SourceFile]) -> None:
    roots = {f.path.split("/")[0] for f in files if "/" in f.path}
    if len(roots) == 1 and files and all("/" in f.path for f in files):
        for f in files:
            f.path = f.path.split("/", 1)[1]


def _decode(raw: bytes) -> str | None:
    if b"\x00" in raw[:2048]:
        return None                       # binary
    return raw.decode("utf-8", errors="replace")


def load_zip(data: bytes) -> tuple[list[SourceFile], list[str]]:
    notes = LoadNotes()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("The uploaded file is not a valid ZIP archive.") from exc
    infos = [i for i in zf.infolist() if not i.is_dir()]
    if sum(i.file_size for i in infos) > config.MAX_UNCOMPRESSED_BYTES:
        raise ValueError("The archive expands to more than 100 MB and was rejected.")
    files: list[SourceFile] = []
    for info in infos:
        if (info.external_attr >> 16) & 0o170000 == 0o120000:      # symlink
            notes.skipped["symlink"] += 1
            continue
        path = _clean(info.filename)
        if path is None:
            notes.skipped["unsafe path"] += 1
            continue
        why = _reason(path)
        if why:
            notes.skipped[why] += 1
            continue
        if info.file_size > config.MAX_FILE_BYTES:
            notes.append(f"Skipped {path}: larger than 1 MB.")
            notes.skipped["too large (over 1 MB)"] += 1
            continue
        if len(files) >= config.MAX_FILES:
            notes.append(f"Stopped after {config.MAX_FILES} files.")
            break
        with zf.open(info) as fh:
            text = _decode(fh.read(config.MAX_FILE_BYTES + 1))
        if text is None:
            notes.skipped["binary"] += 1
            continue
        files.append(SourceFile(path, text))
    _strip_common_root(files)
    notes.append(f"Scanned {len(files)} files; skipped {sum(notes.skipped.values())} (binaries, dependencies, unsupported types).")
    return files, notes


def load_dict(raw: dict[str, str]) -> tuple[list[SourceFile], list[str]]:
    files, notes = [], LoadNotes()
    for name, text in raw.items():
        path = _clean(name)
        if path and _wanted(path) and len(text.encode()) <= config.MAX_FILE_BYTES:
            files.append(SourceFile(path, text))
        else:
            notes.skipped["unsupported, unsafe or too large"] += 1
    notes.append(f"Scanned {len(files)} pasted files.")
    return files, notes


def load_folder(root: str) -> tuple[list[SourceFile], list[str]]:
    files, notes = [], LoadNotes()
    clean_root = os.path.expanduser(root.strip().strip('"').strip("'"))
    for dirpath, dirs, names in os.walk(clean_root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in config.SKIP_DIRS]
        for n in names:
            full = os.path.join(dirpath, n)
            rel = os.path.relpath(full, clean_root).replace(os.sep, "/")
            why = _reason(rel)
            if why or os.path.islink(full) or os.path.getsize(full) > config.MAX_FILE_BYTES:
                notes.skipped[why or "symlink or too large"] += 1
                continue
            with open(full, "rb") as fh:
                text = _decode(fh.read())
            if text is not None:
                files.append(SourceFile(rel, text))
            else:
                notes.skipped["binary"] += 1
    _strip_common_root(files)
    notes.append(f"Scanned {len(files)} files from folder.")
    return files, notes


def load_uploaded_files(items: list[tuple[str, bytes]]) -> tuple[list[SourceFile], list[str]]:
    """Loads a list of (filename, file_bytes) from a browser multi-file or folder upload."""
    files, notes = [], LoadNotes()
    for name, raw in items:
        path = _clean(name)
        if not path:
            notes.skipped["unsafe path"] += 1
            continue
        why = _reason(path)
        if why:
            notes.skipped[why] += 1
            continue
        if len(raw) > config.MAX_FILE_BYTES:
            notes.skipped["too large (over 1 MB)"] += 1
            continue
        if len(files) >= config.MAX_FILES:
            notes.append(f"Stopped after {config.MAX_FILES} files.")
            break
        text = _decode(raw[:config.MAX_FILE_BYTES + 1])
        if text is None:
            notes.skipped["binary"] += 1
            continue
        files.append(SourceFile(path, text))
    _strip_common_root(files)
    notes.append(f"Scanned {len(files)} files from folder upload; skipped {sum(notes.skipped.values())} (binaries, dependencies, unsupported types).")
    return files, notes


def load_local_path(target: str) -> tuple[list[SourceFile], list[str]]:
    """Safely loads a folder, archive, or single code file from a local disk path."""
    clean = os.path.expanduser(target.strip().strip('"').strip("'"))
    if not os.path.exists(clean):
        raise ValueError(f"Path does not exist on disk: {clean}")
    if os.path.isdir(clean):
        return load_folder(clean)
    with open(clean, "rb") as fh:
        raw = fh.read()
    if clean.lower().endswith(".zip"):
        return load_zip(raw)
    text = _decode(raw)
    if text is None:
        raise ValueError(f"Binary or unreadable file: {clean}")
    fname = posixpath.basename(clean.replace(os.sep, "/"))
    files = [SourceFile(fname, text)]
    notes = LoadNotes([f"Scanned single file: {clean}"])
    return files, notes


