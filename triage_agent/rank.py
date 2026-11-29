"""Deterministic ranking of vulnerable packages. No LLM is involved here.

score = severity x usage weight x dev factor

- severity: the highest CVSS v3 base score among the package's OSV advisories. When an
  advisory has no v3 vector, its severity label stands in (CRITICAL 9.5, HIGH 8.0,
  MODERATE 5.5, LOW 2.0; no label at all: 5.0).
- usage weight: imported 1.0 > unknown 0.6 (also an import whose names are never used)
  > imported only by tests 0.4 > not imported 0.2.
- transitive factor: 0.5 for npm packages found only in package-lock.json (see TRANSITIVE_FACTOR).
- dev factor: 0.5 for devDependencies, requirements-dev style files, and packages only named
  by dev tooling (CI workflows, pre-commit, test scripts); else 1.0.

Ties are broken by whether the code calls a function the advisory names, then by
severity, then by name, so the order is stable from run to run.
"""
from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

from . import cvss, reachability
from .models import Finding, Ranked

USAGE_WEIGHT = {"imported": 1.0, "imported_unused": 0.6, "unknown": 0.6, "test_only": 0.4, "not_imported": 0.2}
DEV_FACTOR = 0.5
# A transitive package can't be imported by your code; it runs only when a direct dependency
# calls into it. The row borrows the direct dependency's usage, then halves it: most of what a
# library does never touches any one of its sub-dependencies, so "your code imports express"
# is much weaker evidence for qs than for express itself. 0.5 keeps a used transitive critical
# (9.8 x 1.0 x 0.5 = 4.9) above an unused direct one (9.8 x 0.2 = 1.96). If your code imports
# the transitive package itself, no factor applies.
TRANSITIVE_FACTOR = 0.5
RISKS = ["critical", "high", "medium", "low"]
RISK_ORDER = {r: i for i, r in enumerate(RISKS)}


def risk_for(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _version(s: str | None) -> Version | None:
    try:
        return Version(s) if s else None
    except InvalidVersion:
        return None


def min_fix(finding: Finding) -> str | None:
    """Smallest upgrade that fixes every advisory.

    An advisory can list several fixed versions, one per release line (e.g.
    express: 4.19.2 for 4.x and 5.0.0-beta.3 for 5.x). For each advisory take
    the lowest fix above the current version, then take the highest of those.
    """
    current = _version(finding.dependency.version)
    picks: list[tuple[Version, str]] = []
    for adv in finding.advisories:
        fixes = [(v, raw) for raw in adv.fixed_versions if (v := _version(raw))]
        if current is not None:
            fixes = [(v, raw) for v, raw in fixes if v > current]
        if fixes:
            picks.append(min(fixes))
    return max(picks)[1] if picks else None


def severity(finding: Finding) -> tuple[float, str]:
    scores = [(a.cvss, "cvss") for a in finding.advisories if a.cvss is not None]
    scores += [(cvss.LABEL_SCORE[a.severity], "label") for a in finding.advisories
               if a.cvss is None and a.severity in cvss.LABEL_SCORE]
    if not scores:
        return cvss.UNKNOWN_SCORE, "unknown"
    return max(scores)


def usage_key(usage: dict | None) -> str:
    if not usage:
        return "unknown"
    if usage["status"] == "imported" and (usage.get("reason") or "").startswith("only in tests"):
        return "test_only"
    if usage["status"] == "imported" and usage.get("unused"):
        return "imported_unused"
    return usage["status"]


def advisory_hits(usage: dict | None) -> list[dict]:
    """App-code lines that call a function the advisory names (test files never count)."""
    return [u for u in (usage or {}).get("usages", [])
            if u["kind"] == "advisory_call" and not reachability.is_test_file(u["file"])]


def _evidence(usage: dict | None, limit: int = 3) -> list[str]:
    if not usage:
        return []
    hits = advisory_hits(usage)
    rest = sorted((u for u in usage["usages"] if u not in hits),
                  key=lambda u: (reachability.is_test_file(u["file"]), u["kind"] == "import"))
    return [f"{u['file']}:{u['line']}: {u['code']}" for u in (hits + rest)[:limit]]


def _merge(findings: list[Finding]) -> list[list[Finding]]:
    """The same package at the same version in two manifests (e.g. root and frontend) is one row."""
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        d = f.dependency
        groups.setdefault((d.ecosystem, d.name.lower(), d.version), []).append(f)
    return list(groups.values())


def usage_weight(f: Finding) -> float:
    w = USAGE_WEIGHT[usage_key(f.usage)]
    return w * TRANSITIVE_FACTOR if (f.usage or {}).get("transitive") else w


def rank(findings: list[Finding]) -> list[Ranked]:
    rows = []
    for group in _merge([f for f in findings if f.advisories]):
        # each manifest's usage is scanned in its own folder; the row shows the strongest one,
        # and a package that is direct anywhere counts as direct
        f = max(group, key=lambda g: (usage_weight(g), not g.dependency.transitive, not g.dependency.dev))
        d = f.dependency
        dev = all(g.dependency.dev or (g.usage or {}).get("dev_tool", False) for g in group)
        sev, sev_source = severity(f)
        ukey = usage_key(f.usage)
        score = round(sev * usage_weight(f) * (DEV_FACTOR if dev else 1.0), 2)
        hits = advisory_hits(f.usage)
        detail = (f.usage or {}).get("reason") or "usage not checked"
        rows.append(Ranked(
            rank=0, package=d.name, ecosystem=d.ecosystem, version=d.version, version_source=d.version_source,
            manifests=sorted({g.dependency.manifest for g in group}), dev=dev,
            severity=sev, severity_source=sev_source,
            usage="imported" if ukey in ("test_only", "imported_unused") else ukey, usage_detail=detail,
            score=score, risk=risk_for(score), fixed_version=min_fix(f),
            advisories=[{"id": a.id, "summary": a.summary, "severity": a.severity, "cvss": a.cvss,
                         "aliases": a.aliases, "fixed_versions": a.fixed_versions, "url": a.url}
                        for a in f.advisories],
            evidence=_evidence(f.usage), calls_advisory_function=bool(hits),
            dependency="transitive" if d.transitive else "direct", via=d.via or [],
        ))
    rows.sort(key=lambda r: (-r.score, not r.calls_advisory_function, -r.severity, r.package.lower()))
    for i, r in enumerate(rows, 1):
        r.rank = i
    return rows


def major_bump(current: str | None, target: str | None) -> bool:
    a, b = (re.match(r"v?(\d+)", v or "") for v in (current, target))
    return bool(a and b and int(b.group(1)) > int(a.group(1)))
