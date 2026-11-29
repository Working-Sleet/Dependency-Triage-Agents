"""Render ranked findings: a plain-text table for the terminal, Markdown, and JSON.

The terminal table is ASCII only so it prints cleanly in any Windows console.
"""
from __future__ import annotations

import json

from .models import Ranked
from .rank import major_bump

USAGE_LABEL = {"imported": "imported", "unknown": "unknown", "not_imported": "not imported"}


LEGEND = ("From: lockfile = installed version from a lockfile; pinned = exact in the manifest; "
          "range floor = no lockfile, so the lowest version the range allows.\n"
          "Dep: direct, or via <the direct dependency that installs it>.\n"
          "Score = severity x usage (imported 1.0, unknown 0.6, tests only 0.4, not imported 0.2)"
          " x 0.5 for transitive x 0.5 for dev.\n"
          "Calls it? = your app code calls a function the advisory names.")
SOURCE_LABEL = {"pinned": "pinned", "lockfile": "lockfile", "range_min": "range floor"}


def _version(r: Ranked) -> str:
    return r.version or "?"


def _source(r: Ranked) -> str:
    return SOURCE_LABEL.get(r.version_source or "", "?")


def _dep(r: Ranked) -> str:
    return "direct" if r.dependency == "direct" else f"via {r.via[0]}" if r.via else "transitive"


def _usage(r: Ranked) -> str:
    return f"{USAGE_LABEL.get(r.usage, r.usage)} ({r.usage_detail})"


def _fix(r: Ranked) -> str:
    if not r.fixed_version:
        return "no fix yet"
    return r.fixed_version + (" (major)" if major_bump(r.version, r.fixed_version) else "")


def summary_line(rows: list[Ranked]) -> str:
    direct = [r for r in rows if r.dependency == "direct"]
    trans = [r for r in rows if r.dependency != "direct"]
    counts = {k: sum(1 for r in direct if r.usage == k) for k in ("imported", "unknown", "not_imported")}
    n = len(rows)
    out = (f"{n} vulnerable package{'s' if n != 1 else ''}"
           + (f" ({len(direct)} direct, {len(trans)} transitive)" if trans else "")
           + f": {counts['imported']}{' direct' if trans else ''} imported by your code, "
           f"{counts['unknown']} unknown, {counts['not_imported']} not imported.")
    if trans:
        via_imported = sum(1 for r in trans if r.usage == "imported")
        out += f" {via_imported} of the transitive ones come in through a package your code imports."
    return out


def _header(meta: dict) -> list[str]:
    lines = [f"Scanned {meta['root']}: {meta['dependencies']} dependencies in {meta['manifests']} manifest(s), "
             f"{meta['checked']} checked against OSV."]
    if meta.get("unchecked"):
        lines.append(f"{meta['unchecked']} had no usable version (e.g. '*', git or file links) and were not checked.")
    if not meta["dependencies"]:
        lines.append("No package.json or requirements*.txt found, so nothing was checked.")
    elif not meta.get("advisories_checked", True):
        lines.append("WARNING: the OSV lookup failed, so vulnerabilities were NOT checked. "
                     "Check your connection and run it again.")
    if meta.get("notes_error"):
        lines.append(f"Note: Claude fix notes failed ({meta['notes_error']}); the ranking is unaffected.")
    return lines


def _table(headers: list[str], rows: list[list[str]], max_width: int = 46) -> list[str]:
    rows = [[c if len(c) <= max_width else c[:max_width - 3] + "..." for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    return [fmt.format(*headers), fmt.format(*("-" * w for w in widths))] + [fmt.format(*r) for r in rows]


def _ids(r: Ranked, limit: int = 4) -> str:
    ids = [a["id"] for a in r.advisories]
    more = f" and {len(ids) - limit} more" if len(ids) > limit else ""
    return ", ".join(ids[:limit]) + more


def to_text(rows: list[Ranked], meta: dict, other_updates: list[dict], details: int = 10) -> str:
    lines = _header(meta) + [""]
    if not rows:
        if meta["dependencies"] and meta.get("advisories_checked", True):
            lines.append("No known vulnerabilities.")
    else:
        lines += [summary_line(rows), ""]
        lines += _table(
            ["#", "Package", "Version", "From", "Dep", "Severity", "Usage", "Calls it?", "Score", "Risk", "Fix"],
            [[str(r.rank), f"{r.package}{' (dev)' if r.dev else ''}", _version(r), _source(r), _dep(r),
              f"{r.severity:.1f}", _usage(r), "yes" if r.calls_advisory_function else "", f"{r.score:.2f}",
              r.risk, _fix(r)]
             for r in rows])
        lines += ["", LEGEND]
        detailed = [r for r in rows[:details] if r.evidence or r.fix_note]
        if detailed:
            lines += ["", f"Details for the top {min(details, len(rows))} (all findings are in the JSON output)"]
            for r in detailed:
                where = f" in {', '.join(r.manifests)}" if len(r.manifests) == 1 and "/" in r.manifests[0] else ""
                lines.append(f"{r.rank}. {r.package} {r.version or '?'} ({r.ecosystem}){where}: {_ids(r)}")
                lines += [f"   {e}" for e in r.evidence]
                if r.fix_note:
                    lines.append(f"   Fix: {r.fix_note}")
    if other_updates:
        lines += ["", f"{len(other_updates)} other package(s) have newer versions and no known advisories "
                      "(listed in the JSON output)."]
    return "\n".join(lines).rstrip() + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(rows: list[Ranked], meta: dict, other_updates: list[dict]) -> str:
    lines = ["# Dependency triage report", ""] + _header(meta) + [""]
    if not rows:
        if meta["dependencies"] and meta.get("advisories_checked", True):
            lines.append("No known vulnerabilities.")
        return "\n".join(lines) + "\n"
    lines += [summary_line(rows), "",
              "| # | Package | Version | From | Dep | Severity | Usage | Calls it? | Score | Risk | Fix |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r.rank} | {_cell(r.package)} ({r.ecosystem}){' dev' if r.dev else ''} | {_version(r)} "
                     f"| {_source(r)} | {_cell(_dep(r))} | {r.severity:.1f} | {_cell(_usage(r))} | {'yes' if r.calls_advisory_function else ''} "
                     f"| {r.score:.2f} | {r.risk} | {_fix(r)} |")
    lines += ["", LEGEND, ""]
    for r in rows:
        if not (r.evidence or r.fix_note):
            continue
        lines += [f"### {r.rank}. {r.package} {r.version or '?'}", "",
                  "Advisories: " + ", ".join(f"[{a['id']}]({a['url']})" if a.get("url") else a["id"]
                                             for a in r.advisories), ""]
        if r.fix_note:
            lines += [r.fix_note, ""]
        lines += [f"- `{e}`" for e in r.evidence] + [""]
    if other_updates:
        lines += [f"## Other updates ({len(other_updates)}, no known advisories)", "",
                  ", ".join(f"{u['package']} {u['version']} -> {u['latest']}" for u in other_updates)]
    return "\n".join(lines).rstrip() + "\n"


def to_json(rows: list[Ranked], meta: dict, other_updates: list[dict], unchecked: list[dict]) -> str:
    return json.dumps({"meta": meta, "summary": summary_line(rows) if rows else "No known vulnerabilities.",
                       "findings": [r.to_dict() for r in rows], "other_updates": other_updates,
                       "unchecked": unchecked}, indent=2)
