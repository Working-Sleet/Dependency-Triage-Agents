"""Find where a vulnerable package is used in the repository's own source code.

This is static and text-based: it finds import statements for the package and
the lines that use the names those imports bind (e.g. `_ = require("lodash")`
then `_.template(...)`). It does not follow transitive dependencies or dynamic
imports. Claude reads the evidence alongside the advisory text to judge
whether the vulnerable code path is reachable.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .manifests import SKIP_DIRS
from .models import Dependency

JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"}
PY_EXT = {".py"}
MAX_FILE_BYTES = 1_000_000
MAX_EVIDENCE = 25

# PyPI distribution name -> import name, where they differ beyond case and -/_.
PY_IMPORT_NAMES = {
    "pyyaml": ["yaml"], "pillow": ["PIL"], "beautifulsoup4": ["bs4"], "scikit-learn": ["sklearn"],
    "python-dateutil": ["dateutil"], "pyjwt": ["jwt"], "opencv-python": ["cv2"],
    "protobuf": ["google.protobuf"], "python-dotenv": ["dotenv"], "pycryptodome": ["Crypto"],
    "msgpack-python": ["msgpack"], "django-rest-framework": ["rest_framework"],
    "djangorestframework": ["rest_framework"], "attrs": ["attr", "attrs"],
}


@dataclass
class Usage:
    file: str
    line: int
    code: str
    kind: str  # "import", "use" (calls an imported name) or "advisory_call" (calls a function the advisory names)


@dataclass
class Reachability:
    package: str
    imported: bool
    files: list[str] = field(default_factory=list)
    usages: list[Usage] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def python_import_names(dist: str) -> list[str]:
    key = dist.lower()
    if key in PY_IMPORT_NAMES:
        return PY_IMPORT_NAMES[key]
    return [re.sub(r"[-.]", "_", key)]


def source_files(root: Path, exts: set[str]) -> list[Path]:
    out = []
    for p in root.rglob("*"):
        if p.suffix.lower() not in exts or not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        out.append(p)
    return sorted(out)


def _js_patterns(name: str) -> list[re.Pattern]:
    n = re.escape(name)
    spec = rf"""['"]{n}(?:/[^'"]*)?['"]"""
    return [
        re.compile(rf"\brequire\s*\(\s*{spec}\s*\)"),
        re.compile(rf"\bimport\s*\(\s*{spec}\s*\)"),
        re.compile(rf"\bfrom\s+{spec}"),
        re.compile(rf"^\s*import\s+{spec}"),
    ]


def _js_bindings(line: str) -> list[str]:
    names: list[str] = []
    m = re.search(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", line)
    if m:
        names.append(m.group(1))
    m = re.search(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=", line)
    if m:
        names += _split_names(m.group(1))
    m = re.search(r"\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,|\s+from)", line)
    if m:
        names.append(m.group(1))
    m = re.search(r"\bimport\s+(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^}]*)\}", line)
    if m:
        names += _split_names(m.group(1))
    return names


def _split_names(group: str) -> list[str]:
    out = []
    for part in group.split(","):
        part = part.strip()
        if not part:
            continue
        # `a as b` (import) or `a: b` (destructuring) binds the last name
        out.append(re.split(r"\s+as\s+|\s*:\s*", part)[-1].strip())
    return [n for n in out if re.fullmatch(r"[A-Za-z_$][\w$]*", n)]


def _py_patterns(mod: str) -> list[re.Pattern]:
    m = re.escape(mod)
    return [
        re.compile(rf"^\s*import\s+(?:[\w.]+\s*,\s*)*{m}(?:\.[\w.]+)?\b"),
        re.compile(rf"^\s*from\s+{m}(?:\.[\w.]+)?\s+import\b"),
    ]


def _py_bindings(line: str, mod: str) -> list[str]:
    s = line.strip()
    m = re.match(r"from\s+[\w.]+\s+import\s+\(?(.+?)\)?\s*$", s)
    if m:
        return [p.split(" as ")[-1].strip() for p in m.group(1).split(",") if p.strip() and p.strip() != "*"]
    m = re.match(r"import\s+(.+)$", s)
    if m:
        names = []
        for p in m.group(1).split(","):
            p = p.strip()
            if p.split(" as ")[0].strip().split(".")[0] != mod.split(".")[0]:
                continue
            names.append(p.split(" as ")[1].strip() if " as " in p else p.split(".")[0])
        return names
    return []


# Words that look like calls in advisory prose but aren't useful to match.
_STOPWORDS = {"function", "functions", "method", "methods", "call", "calls", "versions", "version", "prior",
              "affected", "using", "used", "when", "with", "from", "the", "and", "for", "via", "see",
              "this", "that", "these", "those", "vulnerable", "following", "same", "internal", "helper", "each",
              "other", "public", "exported", "callback", "which", "into", "some", "custom"}
# Built-in JS names so common that matching them says nothing (`z.string()`, `x.then()`). Real targets
# like `load`, `parse` or `send` stay matchable: they are often exactly the vulnerable function.
GENERIC_NAMES = {"array", "object", "string", "number", "boolean", "then", "catch", "finally", "push", "join",
                 "split", "filter", "reduce", "keys", "values", "entries", "length", "tostring", "apply", "bind",
                 "slice", "concat", "includes", "trim", "optional", "default"}

_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "testing", "__mocks__", "fixtures"}
_TEST_FILE = re.compile(r"(\.(spec|test|cy|e2e)\.[cm]?[jt]sx?$)|(^test_.*\.py$)|(_test\.py$)|(^conftest\.py$)")


def is_test_file(rel: str) -> bool:
    """True for test code, which can't put a vulnerable path in front of users."""
    parts = rel.split("/")
    return any(p.lower() in _TEST_DIRS for p in parts[:-1]) or bool(_TEST_FILE.search(parts[-1]))


def advisory_function_names(text: str) -> set[str]:
    """Function names an advisory mentions as code, e.g. `res.redirect()` -> redirect."""
    names = set(re.findall(r"([A-Za-z_$][\w$]*)\s*\(\s*\)", text))  # foo() / res.redirect()
    names |= {t.split(".")[-1].rstrip("()") for t in re.findall(r"`([\w$.]+(?:\(\))?)`", text)}  # `x.foo`
    names |= set(re.findall(r"\b([A-Za-z_$][\w$]*)\s+(?:function|method)s?\b", text))  # "the template function"
    names |= set(re.findall(r"\b(?:function|method)s?\s+([A-Za-z_$][\w$]*)", text))  # "method sanitize"
    return {n for n in names if len(n) > 3 and n.lower() not in _STOPWORDS and n.lower() not in GENERIC_NAMES}


def find_usage(root: Path, dep: Dependency, advisory_text: str = "") -> Reachability:
    """Imports of `dep`, calls on the names they bind, and, in those same files,
    calls to any function the advisory text names. The last catches objects the
    package hands you at runtime (e.g. express's `res` in a route handler)."""
    if dep.ecosystem == "npm":
        files, patterns = source_files(root, JS_EXT), _js_patterns(dep.name)
        bindings = _js_bindings
    else:
        files = source_files(root, PY_EXT)
        mods = python_import_names(dep.name)
        patterns = [p for mod in mods for p in _py_patterns(mod)]
        bindings = lambda line: [b for mod in mods for b in _py_bindings(line, mod)]  # noqa: E731

    adv_names = advisory_function_names(advisory_text)
    adv_call = re.compile(r"\.(" + "|".join(map(re.escape, sorted(adv_names))) + r")\s*\(") if adv_names else None

    result = Reachability(dep.name, imported=False)
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        names: set[str] = set()
        import_lines: set[int] = set()
        for i, line in enumerate(lines, 1):
            if any(p.search(line) for p in patterns):
                import_lines.add(i)
                names.update(bindings(line))
                result.usages.append(Usage(rel, i, line.strip()[:200], "import"))
        if not import_lines:
            continue
        result.imported = True
        result.files.append(rel)
        use = (re.compile(r"(?<![\w$.])(" + "|".join(re.escape(n) for n in sorted(names)) + r")\s*[.(\[]")
               if names else None)
        for i, line in enumerate(lines, 1):
            if i in import_lines:
                continue
            if use and use.search(line):
                result.usages.append(Usage(rel, i, line.strip()[:200], "use"))
            elif adv_call and adv_call.search(line):
                result.usages.append(Usage(rel, i, line.strip()[:200], "advisory_call"))
    if len(result.usages) > MAX_EVIDENCE:
        # Keep the lines that say the most: advisory-named calls, then calls, from app code before test code.
        rank = {"advisory_call": 0, "use": 1, "import": 2}
        result.usages.sort(key=lambda u: (is_test_file(u.file), rank[u.kind]))
        result.usages = result.usages[:MAX_EVIDENCE]
        result.truncated = True
    return result
