"""Find and parse dependency manifests in a repository.

Supports package.json (npm: dependencies and devDependencies) and requirements*.txt
(PyPI). Without a lockfile (see lockfiles.py), a version range is checked at the lowest
version it allows (`^4.17.15` -> 4.17.15, `>=2.0,<3` -> 2.0) and marked `range_min`, shown as
"range floor". That is the worst case the manifest permits; the installed version may be newer.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from .models import Dependency

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox", ".cache"}


def find_manifests(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if not path.is_file():
            continue
        if path.name == "package.json" or re.fullmatch(r"requirements.*\.txt", path.name):
            found.append(path)
        elif (path.name == "pyproject.toml" and (path.parent / "poetry.lock").is_file()
              and not any(path.parent.glob("requirements*.txt"))):
            found.append(path)  # a poetry project with no requirements file
    return found


# ---------------------------------------------------------------- npm

_NPM_VER = re.compile(r"^v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")


def _npm_floor(token: str) -> tuple[str, bool] | None:
    """`1.2.x` -> ("1.2.0", False). The bool says whether the token was a full exact version."""
    m = _NPM_VER.match(token)
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    exact = bool(minor and patch and minor.isdigit() and patch.isdigit())
    minor = minor if minor and minor.isdigit() else "0"
    patch = patch if patch and patch.isdigit() else "0"
    return f"{major}.{minor}.{patch}{(pre or '') if exact else ''}", exact


def _semver_key(v: str) -> tuple:
    core, _, pre = v.partition("-")
    return tuple(int(x) for x in core.split(".")) + ((1,) if not pre else (0, pre))


def npm_version(spec: str) -> tuple[str | None, str | None]:
    """Version to check for an npm range, and whether it is "pinned" or "range_min".

    Returns (None, None) for things that aren't registry versions (git, file:, URLs,
    workspace:, npm: aliases) or have no lower bound (`*`, `latest`, `<2`)."""
    spec = spec.strip()
    if not spec or spec in {"*", "x", "X", "latest", "next"} or ":" in spec or "/" in spec:
        return None, None
    alternatives = [a.strip() for a in spec.split("||")]
    floors: list[str] = []
    exact = len(alternatives) == 1
    for alt in alternatives:
        if " - " in alt:  # hyphen range "1.2.3 - 2.0.0"
            alt, exact = alt.split(" - ", 1)[0].strip(), False
        alt = re.sub(r"([<>=^~]+)\s+", r"\1", alt)
        comparators = alt.split()
        if len(comparators) != 1:
            exact = False
        lows: list[str] = []
        for comp in comparators:
            m = re.match(r"^(\^|~>?|>=|=|<=|<|>)?(.*)$", comp)
            op, ver = m.group(1) or "", m.group(2)
            if op in ("<", "<=", ">"):  # no inclusive lower bound here
                exact = False
                continue
            floor = _npm_floor(ver)
            if not floor:
                continue
            if op not in ("", "=") or not floor[1]:
                exact = False
            lows.append(floor[0])
        if lows:
            floors.append(max(lows, key=_semver_key))
    if not floors:
        return None, None
    return min(floors, key=_semver_key), "pinned" if exact else "range_min"


def npm_version_from_spec(spec: str) -> str | None:
    return npm_version(spec)[0]


def parse_package_json(path: Path, root: Path) -> list[Dependency]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return []
    if not isinstance(data, dict):
        return []
    rel = path.relative_to(root).as_posix()
    deps: list[Dependency] = []
    for section, dev in (("dependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            version, source = npm_version(spec)
            deps.append(Dependency(name, "npm", version, spec, rel, dev, source))
    return deps


# ---------------------------------------------------------------- PyPI

def python_version(req: Requirement) -> tuple[str | None, str | None]:
    """`==2.25.0` -> ("2.25.0", "pinned"); `>=2.0,<3` -> ("2.0", "range_min"); `<3` -> (None, None)."""
    lows: list[tuple[Version, str]] = []
    for s in req.specifier:
        v = s.version
        if s.operator in ("==", "===") and "*" not in v:
            return v, "pinned"
        if s.operator == "==" and v.endswith(".*"):
            v = v[:-2]
        elif s.operator not in (">=", "~="):
            continue
        try:
            lows.append((Version(v), v))
        except InvalidVersion:
            continue
    if lows:
        return max(lows)[1], "range_min"
    return None, None


def parse_requirements(path: Path, root: Path) -> list[Dependency]:
    rel = path.relative_to(root).as_posix()
    dev = bool(re.search(r"dev|test|lint|doc", path.name, re.I))
    deps: list[Dependency] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split(" #", 1)[0].strip()
        if line.startswith("#"):
            continue
        line = re.split(r"\s+--", line, maxsplit=1)[0].strip()  # drop --hash=... options
        if not line or line.startswith(("-", "git+", "http:", "https:", ".", "/")):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        if req.url:
            continue
        version, source = python_version(req)
        deps.append(Dependency(req.name, "PyPI", version, line, rel, dev, source))
    return deps


def scan(root: Path, lockfiles: bool = True, transitive: bool = True) -> list[Dependency]:
    """Direct deps from every manifest. With `lockfiles`, exact versions come from
    package-lock.json / poetry.lock / fully pinned requirements files where they exist, and
    (with `transitive`) the npm packages those lockfiles install are added as transitive deps."""
    from . import lockfiles as lf

    deps: list[Dependency] = []
    package_jsons = []
    for path in find_manifests(root):
        if path.name == "package.json":
            deps.extend(parse_package_json(path, root))
            package_jsons.append(path)
        elif path.name == "pyproject.toml":
            deps.extend(lf.poetry_project_deps(path, root))
        else:
            deps.extend(parse_requirements(path, root))
    if not lockfiles:
        return deps
    extra: list[Dependency] = []
    for pj in package_jsons:
        found = lf.apply_package_lock(deps, pj, root)
        if transitive:
            extra += found
    lf.apply_python_locks(deps, root)
    return deps + extra
