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


OSV_QUERY = "https://api.osv.dev/v1/query"
OSV_TIMEOUT = 10  # seconds, per OSV request


class OSVError(RuntimeError):
    """An OSV request failed (timeout, network error, non-200, or a malformed reply)."""


def _osv_call(client: httpx.Client, method: str, url: str, **kw) -> dict:
    try:
        r = client.request(method, url, timeout=OSV_TIMEOUT, **kw)
    except httpx.TimeoutException as e:
        raise OSVError(f"OSV timed out after {OSV_TIMEOUT}s on {url}") from e
    except httpx.HTTPError as e:
        raise OSVError(f"OSV request to {url} failed: {e}") from e
    if r.status_code != 200:
        raise OSVError(f"OSV returned HTTP {r.status_code} for {url}: {r.text[:200]}")
    try:
        return r.json()
    except ValueError as e:
        raise OSVError(f"OSV returned invalid JSON for {url}") from e


def _query(name: str, version: str, ecosystem: str, page_token: str | None = None) -> dict:
    q = {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
    if page_token:
        q["page_token"] = page_token
    return q


def query_osv(name: str, version: str, client: httpx.Client | None = None, ecosystem: str = "PyPI") -> list[str]:
    """Vuln IDs for one package version via POST /v1/query. One request per package: kept for
    debugging and for checking query_osv_batch against it (scripts/compare_osv.py)."""
    own = client is None
    client = client or httpx.Client(follow_redirects=True)
    try:
        ids, token = [], None
        while True:
            data = _osv_call(client, "POST", OSV_QUERY, json=_query(name, version, ecosystem, token))
            ids += [v["id"] for v in data.get("vulns") or []]
            token = data.get("next_page_token")
            if not token:
                return ids
    finally:
        if own:
            client.close()


def query_osv_batch(pairs: list[tuple[str, str]], client: httpx.Client | None = None,
                    ecosystem: str = "PyPI") -> dict[tuple[str, str], list[str]]:
    """Vuln IDs for many (name, version) pairs via POST /v1/querybatch.

    - Up to BATCH_SIZE (1000) queries per request; results come back in query order.
    - querybatch returns IDs only (plus `modified`); details come from /v1/vulns/{id}.
    - A result with `next_page_token` has more IDs: those packages are re-queried with the
      token until no token is left.
    - Raises OSVError on a timeout, a non-200 or a reply with the wrong number of results.
    """
    own = client is None
    client = client or httpx.Client(follow_redirects=True)
    unique = list(dict.fromkeys(pairs))
    out: dict[tuple[str, str], list[str]] = {p: [] for p in unique}
    try:
        pending = [(p, None) for p in unique]  # (pair, page_token)
        while pending:
            again = []
            for start in range(0, len(pending), BATCH_SIZE):
                chunk = pending[start:start + BATCH_SIZE]
                body = {"queries": [_query(n, v, ecosystem, tok) for (n, v), tok in chunk]}
                results = _osv_call(client, "POST", OSV_BATCH, json=body).get("results")
                if not isinstance(results, list) or len(results) != len(chunk):
                    got = len(results) if isinstance(results, list) else "no"
                    raise OSVError(f"OSV querybatch sent {got} results for {len(chunk)} queries")
                for (pair, _), result in zip(chunk, results, strict=True):
                    out[pair] += [v["id"] for v in (result or {}).get("vulns") or []]
                    if (result or {}).get("next_page_token"):
                        again.append((pair, result["next_page_token"]))
            pending = again
        return out
    finally:
        if own:
            client.close()


def _vuln(client: httpx.Client, vid: str, cache: Cache) -> dict:
    hit = cache.get("osv-vuln", vid)
    if hit is not None:
        return hit
    data = _osv_call(client, "GET", OSV_VULN.format(id=vid))
    cache.set("osv-vuln", vid, data)
    return data


def advisories_for(client: httpx.Client, deps: list[Dependency],
                   cache: Cache = NO_CACHE) -> dict[int, list[Advisory]]:
    """Return advisories keyed by index into `deps`. Deps without a usable version are skipped."""
    ids: dict[int, list[str]] = {}
    todo: dict[str, list[tuple[int, Dependency, str]]] = {}  # ecosystem -> uncached deps
    for i, d in enumerate(deps):
        if not d.version:
            continue
        key = f"{d.ecosystem}:{d.name}@{d.version}"
        hit = cache.get("osv-query", key)
        if hit is not None:
            ids[i] = hit
        else:
            todo.setdefault(d.ecosystem, []).append((i, d, key))
    for ecosystem, items in todo.items():
        found = query_osv_batch([(d.name, d.version) for _, d, _ in items], client, ecosystem)
        for i, d, key in items:
            ids[i] = found[(d.name, d.version)]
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
        if latest:  # transitive deps come from a lockfile: no "latest version" or requires lookup needed
            blank = {"version": None, "requires": []}
            with cf.ThreadPoolExecutor(max_workers=8) as pool:
                info = list(pool.map(lambda d: blank if d.transitive else registry_info(client, d, cache), deps))
        else:
            info = [{"version": None, "requires": []}] * len(deps)
        try:
            advs = advisories_for(client, deps, cache)
        except (OSVError, httpx.HTTPError) as e:
            print(f"warning: OSV advisory lookup failed ({e}); continuing without advisories", file=sys.stderr)
            advs = {}
            advisory_error = str(e)
        return [Finding(d, info[i]["version"], advs.get(i, []), requires=info[i]["requires"])
                for i, d in enumerate(deps)]
    finally:
        if own:
            client.close()
