"""Gather update and advisory data for dependencies.

- Latest versions: the npm registry and PyPI JSON API.
- Vulnerabilities: OSV.dev (aggregates GitHub Security Advisories / Dependabot's
  data source, PyPA, and others). No auth needed.
"""
from __future__ import annotations

import concurrent.futures as cf
from urllib.parse import quote

import httpx

from .models import Advisory, Dependency, Finding

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
NPM_LATEST = "https://registry.npmjs.org/{name}/latest"
PYPI_JSON = "https://pypi.org/pypi/{name}/json"


def latest_version(client: httpx.Client, dep: Dependency) -> str | None:
    try:
        if dep.ecosystem == "npm":
            r = client.get(NPM_LATEST.format(name=quote(dep.name, safe="@")))
        else:
            r = client.get(PYPI_JSON.format(name=dep.name))
        r.raise_for_status()
        data = r.json()
        return data.get("version") if dep.ecosystem == "npm" else data["info"]["version"]
    except (httpx.HTTPError, KeyError, ValueError):
        return None


def _parse_advisory(v: dict, dep: Dependency) -> Advisory:
    severity = (v.get("database_specific") or {}).get("severity") or "UNKNOWN"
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
        severity=str(severity).upper(),
        aliases=v.get("aliases", []),
        fixed_versions=sorted(set(fixed)),
        url=url,
        details=(v.get("details") or "")[:1500],
    )


def advisories_for(client: httpx.Client, deps: list[Dependency]) -> dict[int, list[Advisory]]:
    """Return advisories keyed by index into `deps`. Unpinned deps are skipped."""
    queries, index = [], []
    for i, d in enumerate(deps):
        if d.version:
            queries.append({"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version})
            index.append(i)
    out: dict[int, list[Advisory]] = {}
    if not queries:
        return out
    r = client.post(OSV_BATCH, json={"queries": queries})
    r.raise_for_status()
    cache: dict[str, dict] = {}
    for i, result in zip(index, r.json().get("results", [])):
        advs = []
        for v in result.get("vulns") or []:
            vid = v["id"]
            if vid not in cache:
                vr = client.get(OSV_VULN.format(id=vid))
                vr.raise_for_status()
                cache[vid] = vr.json()
            advs.append(_parse_advisory(cache[vid], deps[i]))
        if advs:
            out[i] = advs
    return out


# Set by gather() when the OSV lookup fails, so the report can say vulnerabilities weren't checked.
advisory_error: str | None = None


def gather(deps: list[Dependency], client: httpx.Client | None = None) -> list[Finding]:
    global advisory_error
    advisory_error = None
    own = client is None
    client = client or httpx.Client(timeout=20, follow_redirects=True)
    try:
        with cf.ThreadPoolExecutor(max_workers=8) as pool:
            latest = list(pool.map(lambda d: latest_version(client, d), deps))
        try:
            advs = advisories_for(client, deps)
        except httpx.HTTPError as e:
            import sys
            print(f"warning: OSV advisory lookup failed ({e}); continuing without advisories", file=sys.stderr)
            advs = {}
            advisory_error = str(e)
        return [Finding(d, latest[i], advs.get(i, [])) for i, d in enumerate(deps)]
    finally:
        if own:
            client.close()
