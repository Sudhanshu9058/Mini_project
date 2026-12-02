"""Light data-flow tracking for Python (per function, no cross-function analysis).

Sources: Flask request.*, route parameters. Propagation: assignments, f-strings, concatenation, .format, calls.
Sanitizers: int(), float(), escape(), secure_filename(), basename(), url_for() and similar.
Sinks: SQL execute, eval/exec, shell commands, file open/send_file, outbound HTTP, redirect, render_template_string.
A hit means user input reaches a dangerous call inside one function. It is a strong signal, not proof.
"""
import ast
import re

from .common import Match
from .loader import SourceFile
from .masking import mask_text

SANITIZERS = {"int", "float", "bool", "len", "escape", "secure_filename", "quote", "quote_plus", "basename", "url_for", "UUID",
              "abs", "round", "html_escape", "shlex_quote", "isdigit", "fspath_safe"}
SAFE_ANNOT = {"int", "float", "bool", "UUID"}
ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "api_route"}
_HTTP = re.compile(r"^(requests|httpx)\.(get|post|put|delete|patch|head|request)$|(^|\.)urlopen$")
_SQL_ATTRS = {"execute", "executemany", "executescript", "raw", "query"}


def _fname(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    return ""


class _Flow:
    def __init__(self, f: SourceFile, fn):
        self.f, self.fn = f, fn
        self.t: dict[str, str] = {}       # tainted variable -> where it came from
        self.defline: dict[str, int] = {}
        self.hits: list[tuple[str, Match]] = []

    # ---- is this expression carrying user input? returns the origin text or None
    def origin(self, n):
        if n is None or isinstance(n, ast.Constant):
            return None
        if isinstance(n, ast.Name):
            return self.t.get(n.id)
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            root = n
            while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
                root = root.func if isinstance(root, ast.Call) else root.value
            if isinstance(root, ast.Name) and root.id == "request":
                return ast.unparse(n)[:40]
            return self.origin(n.value)
        if isinstance(n, ast.Call):
            if _fname(n.func) in SANITIZERS:
                return None
            if isinstance(n.func, ast.Attribute):
                o = self.origin(n.func.value)
                if o:
                    return o
            for a in list(n.args) + [k.value for k in n.keywords]:
                o = self.origin(a)
                if o:
                    return o
            return None
        if isinstance(n, ast.JoinedStr):
            return next((o for v in n.values if isinstance(v, ast.FormattedValue) for o in [self.origin(v.value)] if o), None)
        return next((o for c in ast.iter_child_nodes(n) for o in [self.origin(c)] if o), None)

    def assign(self, targets, value, line):
        o = self.origin(value)
        names = [x.id for t in targets for x in ast.walk(t) if isinstance(x, ast.Name)]
        for nm in names:
            if o:
                self.t[nm], self.defline[nm] = o, line
            else:
                self.t.pop(nm, None)

    def hit(self, check, call, note, arg=None):
        line = call.lineno
        text = self.f.lines[line - 1].strip()
        if isinstance(arg, ast.Name) and arg.id in self.defline and self.defline[arg.id] != line:
            text = self.f.lines[self.defline[arg.id] - 1].strip() + "\n" + text
        self.hits.append((check, Match(line, mask_text(text)[:300], "high", note)))

    def sinks(self, call: ast.Call):
        name = ast.unparse(call.func)
        last = _fname(call.func)
        a0 = call.args[0] if call.args else None
        o0 = self.origin(a0)
        kw_shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords)
        if last in _SQL_ATTRS and o0 and not isinstance(a0, ast.Constant):
            self.hit("C2", call, f"User input ({o0}) is used to build SQL", a0)
        elif name in ("eval", "exec", "compile") and o0:
            self.hit("C5", call, f"User input ({o0}) reaches {name}()", a0)
        elif name in ("os.system", "os.popen") and o0:
            self.hit("C5", call, f"User input ({o0}) reaches a shell command", a0)
        elif name.startswith("subprocess.") and o0 and (kw_shell or isinstance(a0, (ast.Name, ast.JoinedStr, ast.BinOp))):
            self.hit("C5", call, f"User input ({o0}) reaches a shell command", a0)
        elif name == "render_template_string" and o0:
            self.hit("C3", call, f"User input ({o0}) is used as a template", a0)
        elif name in ("open", "send_file", "FileResponse", "os.remove", "os.unlink") and o0:
            self.hit("C22", call, f"User input ({o0}) decides which file is opened", a0)
        elif last == "send_from_directory" and len(call.args) > 1 and self.origin(call.args[1]):
            self.hit("C22", call, f"User input ({self.origin(call.args[1])}) decides which file is sent", call.args[1])
        elif _HTTP.search(name) and o0:
            self.hit("C23", call, f"User input ({o0}) decides which URL the server requests", a0)
        elif name in ("redirect", "RedirectResponse") and o0:
            self.hit("C21", call, f"User input ({o0}) decides where the user is redirected", a0)

    def run(self, route_path: str | None):
        conv = {m.group(2): m.group(1) for m in re.finditer(r"<(?:(\w+):)?(\w+)>", route_path or "")}
        args = self.fn.args
        for a in args.args + args.kwonlyargs:
            nm = a.arg
            ann = ast.unparse(a.annotation) if a.annotation else ""
            if nm in ("self", "cls", "request", "response", "db", "session") or ann in SAFE_ANNOT or conv.get(nm) in ("int", "float", "uuid"):
                continue
            self.t[nm] = f"parameter '{nm}'"
        nodes = sorted((n for n in ast.walk(self.fn) if hasattr(n, "lineno")), key=lambda n: (n.lineno, getattr(n, "col_offset", 0)))
        for n in nodes:
            if isinstance(n, ast.Assign):
                self.assign(n.targets, n.value, n.lineno)
            elif isinstance(n, ast.AnnAssign) and n.value is not None:
                self.assign([n.target], n.value, n.lineno)
            elif isinstance(n, ast.AugAssign):
                if self.origin(n.value):
                    self.assign([n.target], n.value, n.lineno)
            elif isinstance(n, ast.For) and self.origin(n.iter):
                self.assign([n.target], n.iter, n.lineno)
            elif isinstance(n, ast.Call):
                self.sinks(n)


def _route_path(fn):
    for d in fn.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_ATTRS and d.args \
                and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
            return d.args[0].value
    return None


def detect_taint(f: SourceFile) -> list[tuple[str, Match]]:
    if f.ext != ".py":
        return []
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError):
        return []
    out, seen = [], set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            flow = _Flow(f, fn)
            path = _route_path(fn)
            if path is None and "request" not in ast.unparse(fn):
                continue                      # no route and no use of the request object: nothing user-controlled
            flow.run(path)
            for cid, m in flow.hits:
                if (cid, m.line) not in seen:
                    seen.add((cid, m.line))
                    out.append((cid, m))
    return out
