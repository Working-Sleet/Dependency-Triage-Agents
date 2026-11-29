"""Exact versions from lockfiles, and transitive npm packages.

- npm: package-lock.json next to a package.json, lockfileVersion 2 or 3 (the "packages" map).
  Direct deps get their installed version. Every other installed package becomes a
  transitive Dependency with `via` set to the chain from a direct dep (["express", "body-parser"]).
  lockfileVersion 1 has no "packages" map and is skipped (range floor is kept).
- Python: poetry.lock, or a fully pinned requirements file (every line `==`) in the same
  folder, gives exact versions for ranged requirements. A poetry project without a
  requirements file gets its direct deps from pyproject.toml. Other formats are skipped.

Without a lockfile nothing changes: ranges stay at their lowest allowed version ("range floor").
"""
from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path

from .models import Dependency

# ---------------------------------------------------------------- npm


def _name_from_path(path: str) -> str:
    """"node_modules/a/node_modules/@s/b" -> "@s/b"."""
    tail = path.rsplit("node_modules/", 1)[-1]
    return tail


def _resolve(packages: dict, from_path: str, name: str) -> str | None:
    """Node's lookup: from_path/node_modules/name, then each parent folder's node_modules."""
    base = from_path
    while True:
        candidate = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
        if candidate in packages:
            return candidate
        if not base:
            return None
        cut = base.rfind("/node_modules/")
        base = base[:cut] if cut >= 0 else ""


def read_package_lock(lock_path: Path) -> dict | None:
    """The lockfile's "packages" map, or None if missing, unreadable or lockfileVersion 1."""
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict) or data.get("lockfileVersion", 1) < 2:
        return None
    return packages


def _walk(packages: dict, roots: set[str]) -> dict[str, list[str]]:
    """Lockfile path -> chain of names from a root, breadth first, so the shortest chain wins."""
    chain: dict[str, list[str]] = {}
    queue: deque[str] = deque()
    for name in sorted(roots):
        p = f"node_modules/{name}"
        if p in packages:
            chain[p] = [name]
            queue.append(p)
    while queue:
        p = queue.popleft()
        entry = packages.get(p) or {}
        wanted = {**(entry.get("dependencies") or {}), **(entry.get("optionalDependencies") or {})}
        for child in sorted(wanted):
            target = _resolve(packages, p, child)
            if target and target not in chain:
                chain[target] = chain[p] + [child]
                queue.append(target)
    return chain


def apply_package_lock(deps: list[Dependency], package_json: Path, root: Path) -> list[Dependency]:
    """Pin the direct deps from `package_json` to their installed versions and return the
    transitive deps found in the lockfile next to it. Changes `deps` in place."""
    lock = package_json.parent / "package-lock.json"
    packages = read_package_lock(lock) if lock.is_file() else None
    if packages is None:
        return []
    lock_rel = lock.relative_to(root).as_posix()
    manifest_rel = package_json.relative_to(root).as_posix()
    mine = [d for d in deps if d.manifest == manifest_rel and d.ecosystem == "npm"]
    direct = {d.name for d in mine}
    prod_direct = {d.name for d in mine if not d.dev}
    for d in deps:
        if d.manifest == manifest_rel and d.ecosystem == "npm":
            entry = packages.get(f"node_modules/{d.name}") or {}
            if entry.get("version") and not entry.get("link"):
                d.version, d.version_source = entry["version"], "lockfile"

    # A package is dev-only when no production dependency installs it. The lockfile's own "dev"
    # flag misses optional ones (fsevents under nodemon is marked "optional", not "dev").
    prod_chain = _walk(packages, prod_direct)
    chain = {**_walk(packages, direct), **prod_chain}  # a production package names a production parent
    prod_paths = set(prod_chain)
    prod_ids = {(packages[p].get("name") or _name_from_path(p), packages[p].get("version")) for p in prod_paths}

    top = {(packages[p].get("name") or _name_from_path(p), packages[p].get("version"))
           for p in chain if p.count("node_modules/") == 1}
    direct_ids = {(d.name, d.version) for d in mine}
    seen: set[tuple[str, str]] = set()
    out: list[Dependency] = []
    for path in sorted(chain, key=lambda x: (len(chain[x]), x)):
        entry = packages[path]
        name, version = entry.get("name") or _name_from_path(path), entry.get("version")
        if len(chain[path]) < 2 or not version or entry.get("link"):
            continue  # direct deps are already in `deps`
        if (name, version) in seen or (name, version) in direct_ids:
            continue  # a nested copy of a direct dep at the same version is the direct row
        seen.add((name, version))
        out.append(Dependency(name, "npm", version, version, lock_rel, (name, version) not in prod_ids, "lockfile",
                              via=chain[path][:-1], hoisted=(name, version) in top))
    return out


# ---------------------------------------------------------------- Python

_POETRY_PKG = re.compile(r'^\[\[package\]\]\s*$(.*?)(?=^\[\[package\]\]|\Z)', re.M | re.S)


def read_poetry_lock(path: Path) -> dict[str, str]:
    """canonical name -> version from poetry.lock (only the [[package]] name/version lines)."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    out = {}
    for block in _POETRY_PKG.findall(text):
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name and version:
            out[canon(name.group(1))] = version.group(1)
    return out


def canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _fully_pinned(deps: list[Dependency], manifest: str) -> bool:
    mine = [d for d in deps if d.manifest == manifest]
    return bool(mine) and all(d.version_source == "pinned" for d in mine)


def apply_python_locks(deps: list[Dependency], root: Path) -> None:
    """Exact versions for ranged PyPI requirements, from poetry.lock or a fully pinned
    requirements file in the same folder. Changes `deps` in place."""
    folders: dict[str, list[Dependency]] = {}
    for d in deps:
        if d.ecosystem == "PyPI":
            folders.setdefault(str(Path(d.manifest).parent), []).append(d)
    for folder, items in folders.items():
        pins: dict[str, tuple[str, str]] = {}  # canon name -> (version, source file)
        manifests = sorted({d.manifest for d in items})
        for m in manifests:
            if _fully_pinned(deps, m):
                for d in items:
                    if d.manifest == m:
                        pins.setdefault(canon(d.name), (d.version, m))
        poetry = root / folder / "poetry.lock"
        if poetry.is_file():
            rel = poetry.relative_to(root).as_posix()
            for name, version in read_poetry_lock(poetry).items():
                pins[name] = (version, rel)  # the lockfile beats another requirements file
        for d in items:
            if d.version_source == "pinned":
                continue
            hit = pins.get(canon(d.name))
            if hit:
                d.version, d.version_source, d.locked_by = hit[0], "lockfile", hit[1]


def poetry_project_deps(pyproject: Path, root: Path) -> list[Dependency]:
    """Direct deps of a poetry project that has a poetry.lock but no requirements file."""
    lock = pyproject.parent / "poetry.lock"
    if not lock.is_file():
        return []
    try:
        text = pyproject.read_text(encoding="utf-8")
    except OSError:
        return []
    versions = read_poetry_lock(lock)
    rel = pyproject.relative_to(root).as_posix()
    lock_rel = lock.relative_to(root).as_posix()
    out = []
    for table in re.finditer(r'^\[tool\.poetry\.(?:group\.([\w-]+)\.)?(dev-)?dependencies\]\s*$(.*?)(?=^\[|\Z)',
                             text, re.M | re.S):
        group, dev_prefix, body = table.groups()
        dev = bool(dev_prefix) or (group is not None and group != "main")
        for name in re.findall(r'^([A-Za-z0-9][\w.-]*)\s*=', body, re.M):
            if name.lower() == "python":
                continue
            version = versions.get(canon(name))
            out.append(Dependency(name, "PyPI", version, f"{name} (poetry)", rel, dev,
                                  "lockfile" if version else None, locked_by=lock_rel if version else None))
    return out
