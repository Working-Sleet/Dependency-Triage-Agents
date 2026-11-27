"""Gather update and advisory data for dependencies.

- Vulnerabilities: OSV.dev (aggregates GitHub Security Advisories, Dependabot's
  data source, plus PyPA and others). POST /v1/querybatch, then GET /v1/vulns/{id}.
  No auth needed.
- Latest versions: the npm registry and PyPI JSON API (shown as "other updates").

Responses are cached as JSON files (see cache.py), so a rerun makes few or no requests.
"""
from __future__ import annotations

import concurrent.futures as cf
import sys
from urllib.parse import quote

import httpx
from packaging.requirements import InvalidRequirement, Requirement

from . import cvss
from .cache import NO_CACHE, Cache
from .models import Advisory, Dependency, Finding

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
NPM_LATEST = "https://registry.npmjs.org/{name}/latest"
PYPI_JSON = "https://pypi.org/pypi/{name}/json"
BATCH_SIZE = 1000  # OSV's limit per querybatch request


def _py_requires(requires_dist: list[str] | None) -> list[str]:
    """Names a PyPI package needs at runtime (skipping optional `extra == ...` ones)."""
    out = []
    for raw in requires_dist or []:
        try:
            req = Requirement(raw)
        except InvalidRequirement:
            continue
        if req.marker is not None and "extra" in str(req.marker):
            continue
        out.append(req.name)
    return out


def registry_info(client: httpx.Client, dep: Dependency, cache: Cache = NO_CACHE) -> dict:
    """{"version": latest version or None, "requires": names the latest version depends on}."""
    key = f"{dep.ecosystem}:{dep.name}"
    hit = cache.get("registry", key)
    if hit is not None:
        return hit
    try:
        if dep.ecosystem == "npm":
            r = client.get(NPM_LATEST.format(name=quote(dep.name, safe="@")))
        else:
            r = client.get(PYPI_JSON.format(name=dep.name))
        r.raise_for_status()
        data = r.json()
        if dep.ecosystem == "npm":
            info = {"version": data.get("version"), "requires": sorted(data.get("dependencies") or {})}
        else:
            info = {"version": data["info"]["version"], "requires": _py_requires(data["info"].get("requires_dist"))}
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
        return {"version": None, "requires": []}
    cache.set("registry", key, info)
    return info


def latest_version(client: httpx.Client, dep: Dependency, cache: Cache = NO_CACHE) -> str | None:
    return registry_info(client, dep, cache)["version"]


def _cvss_vector(v: dict, dep: Dependency) -> str | None:
    entries = list(v.get("severity") or [])
    for affected in v.get("affected", []):
        if affected.get("package", {}).get("name", "").lower() == dep.name.lower():
            entries += affected.get("severity") or []
    for kind in ("CVSS_V3", "CVSS_V4"):  # a v4 vector can't be scored here; v3 preferred
        for e in entries:
            if e.get("type") == kind and e.get("score"):
                return e["score"]
    return None


def parse_advisory(v: dict, dep: Dependency) -> Advisory:
    vector = _cvss_vector(v, dep)
    score = cvss.base_score(vector) if vector else None
    label = (v.get("database_specific") or {}).get("severity")
    label = str(label).upper() if label else (cvss.label_for(score) if score is not None else "UNKNOWN")
    fixed: list[str] = []
    for affected in v.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("name", "").lower() != dep.name.lower():
            continue
        for rng in affected.get("ranges", []):
            fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    refs = v.get("references") or []
    url = next((r["url"] for r in refs if r.get("type") == "ADVISORY"), refs[0]["url"] if refs else None)
    return Advisory(
        id=v["id"],
        summary=v.get("summary") or (v.get("details") or "")[:200],
        severity=label,
        aliases=v.get("aliases", []),
        fixed_versions=sorted(set(fixed)),
        url=url,
        details=(v.get("details") or "")[:1500],
        cvss=score,
        cvss_vector=vector,
    )


def _vuln(client: httpx.Client, vid: str, cache: Cache) -> dict:
    hit = cache.get("osv-vuln", vid)
    if hit is not None:
        return hit
    r = client.get(OSV_VULN.format(id=vid))
    r.raise_for_status()
    data = r.json()
    cache.set("osv-vuln", vid, data)
    return data


def advisories_for(client: httpx.Client, deps: list[Dependency],
                   cache: Cache = NO_CACHE) -> dict[int, list[Advisory]]:
    """Return advisories keyed by index into `deps`. Deps without a usable version are skipped."""
    ids: dict[int, list[str]] = {}
    todo: list[tuple[int, dict, str]] = []
    for i, d in enumerate(deps):
        if not d.version:
            continue
        q = {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
        key = f"{d.ecosystem}:{d.name}@{d.version}"
        hit = cache.get("osv-query", key)
        if hit is not None:
            ids[i] = hit
        else:
            todo.append((i, q, key))
    for start in range(0, len(todo), BATCH_SIZE):
        chunk = todo[start:start + BATCH_SIZE]
        r = client.post(OSV_BATCH, json={"queries": [q for _, q, _ in chunk]})
        r.raise_for_status()
        for (i, _, key), result in zip(chunk, r.json().get("results", [])):
            ids[i] = [v["id"] for v in result.get("vulns") or []]
            cache.set("osv-query", key, ids[i])
    out: dict[int, list[Advisory]] = {}
    for i, vids in ids.items():
        advs = [parse_advisory(_vuln(client, vid, cache), deps[i]) for vid in vids]
        if advs:
            out[i] = advs
    return out


# Set by gather() when the OSV lookup fails, so the report can say vulnerabilities weren't checked.
advisory_error: str | None = None


def gather(deps: list[Dependency], client: httpx.Client | None = None, cache: Cache = NO_CACHE,
           latest: bool = True) -> list[Finding]:
    global advisory_error
    advisory_error = None
    own = client is None
    client = client or httpx.Client(timeout=20, follow_redirects=True)
    try:
        if latest:
            with cf.ThreadPoolExecutor(max_workers=8) as pool:
                info = list(pool.map(lambda d: registry_info(client, d, cache), deps))
        else:
            info = [{"version": None, "requires": []}] * len(deps)
        try:
            advs = advisories_for(client, deps, cache)
        except httpx.HTTPError as e:
            print(f"warning: OSV advisory lookup failed ({e}); continuing without advisories", file=sys.stderr)
            advs = {}
            advisory_error = str(e)
        return [Finding(d, info[i]["version"], advs.get(i, []), requires=info[i]["requires"])
                for i, d in enumerate(deps)]
    finally:
        if own:
            client.close()
