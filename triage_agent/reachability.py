"""Find where a vulnerable package is used in the repository's own source code.

Python files are parsed with the `ast` module: imports (including
`importlib.import_module("x")`), the names they bind, and the lines that use those
names. Files that don't parse (e.g. Python 2) fall back to a line-based search.
JS/TS files use a line-based search for `require()`, `import ... from` and `import()`.

Each package gets a usage status:
- imported: some source file imports it (file:line examples in `usages`).
- unknown: no import found, but the repo may still use it another way: it is
  named in package.json scripts or tool config (CLI tools, plugins), it is an
  `@types/` package, or the repo has no source files in that language.
- not_imported: none of the above.

It does not follow calls across files or into other packages.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .manifests import SKIP_DIRS, find_manifests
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
    "psycopg2-binary": ["psycopg2"], "mysqlclient": ["MySQLdb"], "pyopenssl": ["OpenSSL"],
    "pycrypto": ["Crypto"], "pysocks": ["socks"], "python-magic": ["magic"], "dnspython": ["dns"],
    "websocket-client": ["websocket"], "python-jose": ["jose"], "ruamel.yaml": ["ruamel.yaml"],
    "python-multipart": ["multipart", "python_multipart"], "setuptools": ["setuptools", "pkg_resources"],
    "google-cloud-storage": ["google.cloud.storage"], "pymupdf": ["fitz"], "faiss-cpu": ["faiss"],
    "django-crispy-forms": ["crispy_forms"], "django-allauth": ["allauth"], "django-cors-headers": ["corsheaders"],
    "django-filter": ["django_filters"], "django-environ": ["environ"], "django-debug-toolbar": ["debug_toolbar"],
    "django-storages": ["storages"], "djangorestframework-simplejwt": ["rest_framework_simplejwt"],
    "python-ldap": ["ldap"], "pyserial": ["serial"], "pyzmq": ["zmq"], "pygithub": ["github"],
    "gitpython": ["git"], "social-auth-core": ["social_core"], "social-auth-app-django": ["social_django"],
    "vcrpy": ["vcr"], "python-gnupg": ["gnupg"], "pyasn1-modules": ["pyasn1_modules"], "pynacl": ["nacl"],
    "google-api-python-client": ["googleapiclient"], "opensearch-py": ["opensearchpy"], "ujson": ["ujson"],
    "python-slugify": ["slugify"], "beautifulsoup": ["BeautifulSoup"], "scikit-image": ["skimage"],
}


@dataclass
class Usage:
    file: str
    line: int
    code: str
    # "import", "use" (uses an imported name), "advisory_call" (calls a function the advisory names),
    # or "string_ref" (the package named in a string, e.g. Django INSTALLED_APPS or grunt.loadNpmTasks)
    kind: str


@dataclass
class Reachability:
    package: str
    imported: bool
    files: list[str] = field(default_factory=list)
    usages: list[Usage] = field(default_factory=list)
    truncated: bool = False
    status: str = "not_imported"  # imported | unknown | not_imported
    reason: str = ""  # why, in a few words: "3 files", "only in tests", "named in package.json scripts"
    unused: bool = False  # imported by app code, but nothing it imports is ever used
    dev_tool: bool = False  # only named by dev tooling (CI, linters, test scripts): ranked like a dev dep

    def to_dict(self) -> dict:
        return asdict(self)


def python_import_names(dist: str) -> list[str]:
    """Import names to look for. Known mismatches come from PY_IMPORT_NAMES; otherwise the
    distribution name with -/. as _, plus common prefixes and suffixes dropped
    (django-allauth -> allauth, python-jose -> jose, psycopg2-binary -> psycopg2)."""
    key = re.sub(r"[-_.]+", "-", dist.lower())
    if dist.lower() in PY_IMPORT_NAMES or key in PY_IMPORT_NAMES:
        return PY_IMPORT_NAMES.get(dist.lower()) or PY_IMPORT_NAMES[key]
    names = [key.replace("-", "_")]
    if "." in dist:
        names.append(dist.lower())  # namespace packages: zope.interface
    stripped = re.sub(r"^(python|py|django)-", "", key)
    stripped = re.sub(r"-(python|py|binary)$", "", stripped)
    if stripped != key and len(stripped) > 2:
        names.append(stripped.replace("-", "_"))
    return names


_FILES_CACHE: dict[tuple[str, tuple], list[Path]] = {}


def source_files(root: Path, exts: set[str]) -> list[Path]:
    key = (str(root), tuple(sorted(exts)))
    if key not in _FILES_CACHE:
        _FILES_CACHE[key] = _source_files(root, exts)
    return _FILES_CACHE[key]


def _manifest_scope(root: Path, manifest: str) -> str:
    """Directory (relative, posix, "" for the root) whose code a manifest covers.
    `requirements/base.txt` covers its parent folder, not just `requirements/`."""
    parts = Path(manifest).parts[:-1]
    if parts and parts[-1].lower() in {"requirements", "reqs", "deps"}:
        parts = parts[:-1]
    return "/".join(parts)


def scoped_files(root: Path, dep: Dependency, exts: set[str]) -> list[Path]:
    """Source files a dependency's manifest covers: the manifest's folder and below, minus
    subfolders with their own manifest for the same ecosystem (e.g. frontend/package.json,
    or one requirements.txt per sub-app)."""
    scope = _manifest_scope(root, dep.manifest)
    kind = "package.json" if dep.ecosystem == "npm" else "requirements"
    nested = {_manifest_scope(root, m.relative_to(root).as_posix()) for m in _manifests(root)
              if (m.name == "package.json") == (kind == "package.json")}
    nested = {n for n in nested if n != scope and (scope == "" or n.startswith(scope + "/"))}
    out = []
    for p in source_files(root, exts):
        rel = p.relative_to(root).as_posix()
        if scope and not rel.startswith(scope + "/"):
            continue
        if any(rel.startswith(n + "/") for n in nested):
            continue
        out.append(p)
    return out


_MANIFESTS_CACHE: dict[str, list[Path]] = {}


def _manifests(root: Path) -> list[Path]:
    if str(root) not in _MANIFESTS_CACHE:
        _MANIFESTS_CACHE[str(root)] = find_manifests(root)
    return _MANIFESTS_CACHE[str(root)]


def _source_files(root: Path, exts: set[str]) -> list[Path]:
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

_TEST_DIRS = {"test", "tests", "unittests", "unit_tests", "integration_tests", "__tests__", "spec", "specs", "e2e", "cypress", "testing", "__mocks__", "fixtures"}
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
    # "the load and load_all functions", "parse, stringify or merge methods"
    for group in re.findall(r"\b((?:[A-Za-z_$][\w$]*\s*(?:,|\band\b|\bor\b)\s*)+)[A-Za-z_$][\w$]*\s+"
                            r"(?:function|method)s\b", text):
        names |= set(re.findall(r"[A-Za-z_$][\w$]*", group)) - {"and", "or"}
    # "method sanitize": the word after only counts if it looks like code (snake_case, camelCase, or a call)
    names |= {n for n in re.findall(r"\b(?:function|method)s?\s+`?([A-Za-z_$][\w$]*)(?=`?\s*\(|`)", text)}
    names |= {n for n in re.findall(r"\b(?:function|method)s?\s+([A-Za-z_$][\w$]*)", text)
              if "_" in n or re.search(r"[a-z][A-Z]", n)}
    return {n for n in names if len(n) > 3 and n.lower() not in _STOPWORDS and n.lower() not in GENERIC_NAMES}


# ---------------------------------------------------------------- Python (ast)

@dataclass
class _PyFile:
    ok: bool
    imports: list[tuple[str, int, str | None, str | None]] = field(default_factory=list)  # module, line, bound, sub
    names: dict[str, set[int]] = field(default_factory=dict)  # Name loads
    # x.attr(...) -> attr: {(line, root name of x)}, e.g. Image.open(f).load() -> ("load", (n, "Image"))
    attr_calls: dict[str, set[tuple[int, str | None]]] = field(default_factory=dict)
    name_calls: dict[str, set[int]] = field(default_factory=dict)  # attr(...)
    strings: dict[str, set[int]] = field(default_factory=dict)  # dotted-name string constants ("crispy_forms")
    assigns: list[tuple[str, str]] = field(default_factory=list)  # (target, root name of value): im = Image.open()


_PY_CACHE: dict[tuple[str, int], _PyFile] = {}
_DOTTED = re.compile(r"^[A-Za-z_]\w*(\.\w+)*$")


def _parse_py(path: Path, text: str) -> _PyFile:
    try:
        key = (str(path), path.stat().st_mtime_ns)
    except OSError:
        key = (str(path), 0)
    if key in _PY_CACHE:
        return _PY_CACHE[key]
    try:
        tree = ast.parse(text, filename=str(path))
    except (SyntaxError, ValueError):
        info = _PyFile(ok=False)
    else:
        info = _PyFile(ok=True)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    info.imports.append((a.name, node.lineno, a.asname or a.name.split(".")[0], None))
            elif isinstance(node, ast.ImportFrom):
                if node.level or not node.module:
                    continue  # relative import: the repo's own code
                for a in node.names:
                    bound = None if a.name == "*" else (a.asname or a.name)
                    info.imports.append((node.module, node.lineno, bound, None if a.name == "*" else a.name))
            elif isinstance(node, ast.Call):
                f = node.func
                if isinstance(f, ast.Attribute):
                    info.attr_calls.setdefault(f.attr, set()).add((node.lineno, _root_name(f.value)))
                    fname = f.attr
                elif isinstance(f, ast.Name):
                    info.name_calls.setdefault(f.id, set()).add(node.lineno)
                    fname = f.id
                else:
                    fname = None
                if (fname in ("import_module", "__import__") and node.args
                        and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                    info.imports.append((node.args[0].value, node.lineno, None, None))
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                root = _root_name(node.value)
                if root:
                    info.assigns.append((node.targets[0].id, root))
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                info.names.setdefault(node.id, set()).add(node.lineno)
            elif (isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 200
                  and _DOTTED.match(node.value)):
                info.strings.setdefault(node.value.lower(), set()).add(node.lineno)
    _PY_CACHE[key] = info
    return info


def _root_name(node) -> str | None:
    """`a.b(c).d[0]` -> "a"."""
    while isinstance(node, (ast.Attribute, ast.Call, ast.Subscript)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


def _assigned_from(info: _PyFile, bound: set[str]) -> set[str]:
    out: set[str] = set()
    for target, root in info.assigns:
        if root in bound:
            out.add(target)
    return out


def _module_matches(module: str, sub: str | None, wanted: str) -> bool:
    module, wanted = module.lower(), wanted.lower()
    candidates = [module] + ([f"{module}.{sub.lower()}"] if sub else [])
    return any(c == wanted or c.startswith(wanted + ".") for c in candidates)


def _python_file_usage(info: _PyFile, lines: list[str], rel: str, mods: list[str],
                       adv_names: set[str]) -> list[Usage]:
    hits = [(line, bound) for module, line, bound, sub in info.imports
            if any(_module_matches(module, sub, m) for m in mods)]
    if not hits:
        return []
    import_lines = {line for line, _ in hits}
    bound = {b for _, b in hits if b}
    out = [Usage(rel, line, lines[line - 1].strip()[:200], "import") for line in sorted(import_lines)]
    # Only calls on something this package bound: `yaml.load()` is not a Pillow call. Names
    # assigned from the package (`im = Image.open(f)`, then `im.load()`) count too.
    owners = bound | _assigned_from(info, bound)
    adv_lines: set[int] = set()
    for n in adv_names:
        adv_lines |= {line for line, root in info.attr_calls.get(n, set()) if root in owners}
        if n in bound:
            adv_lines |= info.name_calls.get(n, set())
    use_lines: set[int] = set()
    for b in bound:
        use_lines |= info.names.get(b, set())
    for line in sorted((adv_lines | use_lines) - import_lines):
        kind = "advisory_call" if line in adv_lines else "use"
        out.append(Usage(rel, line, lines[line - 1].strip()[:200], kind))
    return out


# ---------------------------------------------------------------- line-based (JS/TS, unparseable Python)

def _line_usage(lines: list[str], rel: str, patterns, bindings, adv_call) -> list[Usage]:
    names: set[str] = set()
    import_lines: set[int] = set()
    out: list[Usage] = []
    for i, line in enumerate(lines, 1):
        if any(p.search(line) for p in patterns):
            import_lines.add(i)
            names.update(bindings(line))
            out.append(Usage(rel, i, line.strip()[:200], "import"))
    if not import_lines:
        return []
    use = (re.compile(r"(?<![\w$.])(" + "|".join(re.escape(n) for n in sorted(names)) + r")\s*[.(\[]")
           if names else None)
    for i, line in enumerate(lines, 1):
        if i in import_lines:
            continue
        if adv_call and adv_call.search(line):
            out.append(Usage(rel, i, line.strip()[:200], "advisory_call"))
        elif use and use.search(line):
            out.append(Usage(rel, i, line.strip()[:200], "use"))
    return out


# ---------------------------------------------------------------- "unknown": used without an import

def _string_refs(path: Path, text: str, lines: list[str], rel: str, dep: Dependency, mods: list[str]) -> list[Usage]:
    """Lines that name the package in a string: frameworks that load code by name."""
    out = []
    if dep.ecosystem == "PyPI":
        info = _parse_py(path, text)
        if not info.ok:
            return []
        for s, nums in info.strings.items():
            if any(s == m.lower() or s.startswith(m.lower() + ".") for m in mods):
                out += [Usage(rel, n, lines[n - 1].strip()[:200], "string_ref") for n in nums]
    else:
        pat = re.compile(rf"""['"`]{re.escape(dep.name)}(?:/[^'"`]*)?['"`]""")
        out = [Usage(rel, i, line.strip()[:200], "string_ref") for i, line in enumerate(lines, 1) if pat.search(line)]
    return sorted(out, key=lambda u: u.line)


# Files that name tools a project runs. Procfile and Dockerfiles run in production; the rest
# (CI, linters, test runners, pre-commit) are development tooling and rank like dev deps.
_PROD_TOOLING = {"procfile"}
_DEV_TOOLING = {"makefile", "tox.ini", "noxfile.py", "angular.json", ".pre-commit-config.yaml", "setup.cfg",
                "pytest.ini", ".babelrc", ".babelrc.json", "babel.config.json", ".mocharc.json", ".mocharc.yml",
                "jest.config.json", ".stylelintrc", ".stylelintrc.json", ".prettierrc", ".prettierrc.json",
                "nodemon.json", "lerna.json", "nx.json", ".nycrc", ".nycrc.json"}
_PROD_SCRIPTS = re.compile(r"^(start|serve|server|prod|production|postinstall)(:|$)", re.I)
_TOOLING_CACHE: dict[str, list[tuple[str, str, bool]]] = {}


def _tooling_kind(rel: str) -> bool | None:
    """None if not a tooling file, else True for dev tooling, False for production."""
    name = rel.rsplit("/", 1)[-1].lower()
    if name in _PROD_TOOLING or name.startswith("dockerfile"):
        return False
    if (name in _DEV_TOOLING or name.startswith((".eslintrc", "tsconfig"))
            or (rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")))):
        return True
    return None


def tooling_text(root: Path) -> list[tuple[str, str, bool]]:
    """(where, text, is_dev_tooling) for places that name packages without importing them:
    package.json scripts, pyproject [tool.*] tables, CI workflows, Dockerfiles and tool config."""
    key = str(root)
    if key in _TOOLING_CACHE:
        return _TOOLING_CACHE[key]
    out: list[tuple[str, str, bool]] = []
    for p in root.rglob("*"):
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]) or not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        try:
            if p.name == "package.json":
                data = json.loads(p.read_text(encoding="utf-8"))
                scripts = data.get("scripts") if isinstance(data, dict) else None
                if isinstance(scripts, dict):
                    prod = " ".join(str(v) for k, v in scripts.items() if _PROD_SCRIPTS.match(k))
                    dev = " ".join(str(v) for k, v in scripts.items() if not _PROD_SCRIPTS.match(k))
                    out += [(f"{rel} scripts", prod, False), (f"{rel} scripts", dev, True)]
            elif p.name == "pyproject.toml":
                text = p.read_text(encoding="utf-8", errors="replace")
                # only [tool.*] tables: [project] lists every dependency, which proves nothing
                tool = re.findall(r"^\[tool\..*?(?=^\[(?!tool\.)|\Z)", text, re.M | re.S)
                if tool:
                    out.append((rel, "\n".join(tool), True))
            elif (kind := _tooling_kind(rel)) is not None and p.stat().st_size < MAX_FILE_BYTES:
                out.append((rel, p.read_text(encoding="utf-8", errors="replace"), kind))
        except (OSError, ValueError):
            continue
    # production mentions first, so a package named in both counts as production
    out.sort(key=lambda t: t[2])
    _TOOLING_CACHE[key] = out
    return out


def tooling_mention(root: Path, dep: Dependency) -> tuple[str, bool] | None:
    names = {dep.name}
    if dep.ecosystem == "PyPI":
        names |= set(python_import_names(dep.name))
    for rel, text, dev in tooling_text(root):
        for n in names:
            if re.search(rf"(?<![\w@/.-]){re.escape(n)}(?![\w-])", text, re.I):
                return rel, dev
    return None


# ---------------------------------------------------------------- entry point

def find_usage(root: Path, dep: Dependency, advisory_text: str = "") -> Reachability:
    """Imports of `dep`, uses of the names they bind, and, in those same files, calls to any
    function the advisory text names. The last catches objects the package hands you at
    runtime (e.g. express's `res` in a route handler)."""
    adv_names = advisory_function_names(advisory_text)
    adv_call = re.compile(r"\.(" + "|".join(map(re.escape, sorted(adv_names))) + r")\s*\(") if adv_names else None
    if dep.ecosystem == "npm":
        files, patterns, bindings, mods = scoped_files(root, dep, JS_EXT), _js_patterns(dep.name), _js_bindings, []
    else:
        files = scoped_files(root, dep, PY_EXT)
        mods = python_import_names(dep.name)
        patterns = [p for mod in mods for p in _py_patterns(mod)]
        bindings = lambda line: [b for mod in mods for b in _py_bindings(line, mod)]  # noqa: E731

    result = Reachability(dep.name, imported=False)
    string_refs: list[Usage] = []
    used_files: set[str] = set()
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        rel = path.relative_to(root).as_posix()
        info = _parse_py(path, text) if dep.ecosystem == "PyPI" else None
        if info is not None and info.ok:
            usages = _python_file_usage(info, lines, rel, mods, adv_names)
        else:
            usages = _line_usage(lines, rel, patterns, bindings, adv_call)
        if usages:
            result.imported = True
            result.files.append(rel)
            result.usages += usages
            if any(u.kind != "import" for u in usages):
                used_files.add(rel)
            elif info is not None and info.ok:
                if any(b is None for m, _, b, sub in info.imports if any(_module_matches(m, sub, x) for x in mods)):
                    used_files.add(rel)  # `from x import *` or import_module("x"): can't track the names
            elif any(not bindings(u.code) for u in usages):
                used_files.add(rel)  # side-effect import (`import "x"`, `require("x").config()`)
        elif not result.imported:
            string_refs += _string_refs(path, text, lines, rel, dep, mods)

    if result.imported:
        result.status = "imported"
        if all(is_test_file(f) for f in result.files):
            result.reason = "only in tests"
        else:
            app = [f for f in result.files if not is_test_file(f)]
            result.reason = f"{len(app)} file{'s' if len(app) != 1 else ''}"
            if not any(f in used_files for f in app):
                result.unused = True
                result.reason = f"imported in {result.reason} but never used"
    elif string_refs:
        app = [u for u in string_refs if not is_test_file(u.file)] or string_refs
        result.status = "unknown"
        result.reason = f"not imported, but named in a string at {app[0].file}:{app[0].line}"
        result.usages = app
    elif not files:
        result.status = "unknown"
        where = _manifest_scope(root, dep.manifest) or "the repo"
        result.reason = f"no {'JS/TS' if dep.ecosystem == 'npm' else 'Python'} source files in {where}"
    elif dep.ecosystem == "npm" and dep.name.startswith("@types/"):
        result.status, result.reason = "unknown", "type definitions, used by the compiler"
    elif mention := tooling_mention(root, dep):
        where, result.dev_tool = mention
        result.status = "unknown"
        result.reason = f"not imported, but named in {where}" + (" (dev tooling)" if result.dev_tool else "")
    else:
        result.status, result.reason = "not_imported", "no import found"

    if len(result.usages) > MAX_EVIDENCE:
        # Keep the lines that say the most: advisory-named calls, then uses, from app code before test code.
        rank = {"advisory_call": 0, "use": 1, "import": 2, "string_ref": 3}
        result.usages.sort(key=lambda u: (is_test_file(u.file), rank[u.kind]))
        result.usages = result.usages[:MAX_EVIDENCE]
        result.truncated = True
    return result


# ---------------------------------------------------------------- pulled in by another dependency

def _canon(ecosystem: str, name: str) -> str:
    return name.lower() if ecosystem == "npm" else re.sub(r"[-_.]+", "-", name).lower()


def mark_required_by(root: Path, findings: list, max_depth: int = 3) -> None:
    """A vulnerable package your code never imports can still run inside one it does
    (urllib3 inside requests). For each not_imported finding, walk up to `max_depth`
    levels of the repo's own dependencies that require it; if one of them is imported by
    app code, the finding becomes unknown ("required by requests, which your code imports")."""
    parents: dict[tuple[str, str], list] = {}
    for f in findings:
        for child in f.requires:
            parents.setdefault((f.dependency.ecosystem, _canon(f.dependency.ecosystem, child)), []).append(f)
    status: dict[tuple[str, str], str | None] = {}

    def used_by_app(f) -> str | None:
        """"imports" or "loads" if app code uses `f`, else None."""
        key = (f.dependency.ecosystem, _canon(f.dependency.ecosystem, f.dependency.name))
        if key not in status:
            u = find_usage(root, f.dependency).to_dict() if not f.usage else f.usage
            if u["status"] == "imported" and u.get("reason") != "only in tests":
                status[key] = "imports"
            elif u["status"] == "unknown" and not u.get("dev_tool") and "named in" in u.get("reason", ""):
                status[key] = "loads by name or runs"  # Django INSTALLED_APPS, Procfile, Dockerfile
            else:
                status[key] = None
        return status[key]

    for f in findings:
        if not f.usage or f.usage["status"] != "not_imported" or f.dependency.transitive:
            continue
        eco = f.dependency.ecosystem
        frontier, seen, chain, how = [(_canon(eco, f.dependency.name), [])], set(), None, None
        for _ in range(max_depth):
            nxt = []
            for name, path in frontier:
                for p in parents.get((eco, name), []):
                    pname = _canon(eco, p.dependency.name)
                    if pname in seen or p is f:
                        continue
                    seen.add(pname)
                    if how := used_by_app(p):
                        chain = [p.dependency.name] + path
                        break
                    nxt.append((pname, [p.dependency.name] + path))
                if chain:
                    break
            if chain or not nxt:
                break
            frontier = nxt
        if chain:
            via = " -> ".join(chain)
            f.usage["status"] = "unknown"
            f.usage["reason"] = f"not imported, but required by {via}, which your code {how}"
            f.usage["required_by"] = chain


# ---------------------------------------------------------------- transitive npm deps (from a lockfile)

_PARENT_CACHE: dict[tuple[str, str, str], dict] = {}


def transitive_usage(root: Path, dep: Dependency, own: dict) -> dict:
    """Usage for a package that only a lockfile lists. If your code imports it anyway, that
    import counts as is, unless this copy is nested under another package (your import loads a
    different copy). Otherwise it borrows the usage of the direct dep that pulls it in
    (`dep.via[0]`), marked `transitive` so rank.py can weight it down."""
    chain = " > ".join(dep.via + [dep.name])
    if own["status"] == "imported" and dep.hoisted:
        own["reason"] += f" (imported directly, though only installed as {chain})"
        return own
    parent_manifest = Path(dep.manifest).with_name("package.json").as_posix()
    key = (str(root), parent_manifest, dep.via[0])
    if key not in _PARENT_CACHE:
        parent = Dependency(dep.via[0], dep.ecosystem, None, "", parent_manifest)
        _PARENT_CACHE[key] = find_usage(root, parent).to_dict()
    p = _PARENT_CACHE[key]
    return {**p, "transitive": True, "package": dep.name,
            "reason": f"via {chain}; {dep.via[0]} {_short(p)}"}


def _short(u: dict) -> str:
    if u["status"] == "imported":
        return "imported" + ("" if u["reason"].startswith("imported") else f" ({u['reason']})")
    return u["status"].replace("_", " ") + (f" ({u['reason']})" if u.get("reason") else "")
