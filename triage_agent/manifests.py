"""Find and parse dependency manifests in a repository.

v0 supports package.json (npm) and requirements*.txt (PyPI). Lockfiles are not
parsed yet, so npm versions come from the lower bound of the declared range
(e.g. "^4.17.15" -> 4.17.15) and Python versions only from exact "==" pins.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Dependency

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox"}

_NPM_SIMPLE = re.compile(r"^[\^~=v]?\s*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)$")
_PY_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*(.*)$")
_PY_PIN = re.compile(r"^==\s*([0-9][0-9A-Za-z.\-+!]*)$")


def find_manifests(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if not path.is_file():
            continue
        if path.name == "package.json" or re.fullmatch(r"requirements.*\.txt", path.name):
            found.append(path)
    return found


def npm_version_from_spec(spec: str) -> str | None:
    m = _NPM_SIMPLE.match(spec.strip())
    return m.group(1) if m else None


def parse_package_json(path: Path, root: Path) -> list[Dependency]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    rel = str(path.relative_to(root))
    deps: list[Dependency] = []
    for section, dev in (("dependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            deps.append(Dependency(name, "npm", npm_version_from_spec(spec), spec, rel, dev))
    return deps


def parse_requirements(path: Path, root: Path) -> list[Dependency]:
    rel = str(path.relative_to(root))
    dev = "dev" in path.name or "test" in path.name
    deps: list[Dependency] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        m = _PY_REQ.match(line)
        if not m:
            continue
        name, _extras, rest = m.groups()
        pin = _PY_PIN.match(rest.strip())
        deps.append(Dependency(name, "PyPI", pin.group(1) if pin else None, line, rel, dev))
    return deps


def scan(root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    for path in find_manifests(root):
        if path.name == "package.json":
            deps.extend(parse_package_json(path, root))
        else:
            deps.extend(parse_requirements(path, root))
    return deps
