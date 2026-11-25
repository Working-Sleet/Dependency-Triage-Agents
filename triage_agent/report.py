from __future__ import annotations

import json

from .models import Decision

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "none": "⚪"}
REACH_LABEL = {
    "reachable": "✅ reachable",
    "likely_reachable": "likely reachable",
    "unlikely": "unlikely",
    "not_used": "not used",
    "unknown": "used, unclear",
    "not_applicable": "-",
}


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(summary: str, decisions: list[Decision], meta: dict) -> str:
    lines = ["# Dependency triage report", "",
             f"Scanned `{meta['root']}`: {meta['dependencies']} dependencies in {meta['manifests']} manifest(s). "
             f"Triage by {meta['triager']}.", "", summary, ""]
    if meta.get("llm_error"):
        lines += [f"> ⚠️ Claude triage failed, so this report uses the free rules instead: {_cell(meta['llm_error'])}", ""]
    if meta["dependencies"] and not meta.get("advisories_checked", True):
        lines += ["> ⚠️ The vulnerability lookup (OSV.dev) failed, so **vulnerabilities were not checked**. "
                  "Only version updates are listed. Check your connection and run it again.", ""]
    if not decisions:
        if meta["dependencies"] and meta.get("advisories_checked", True):
            lines.append("Nothing needs attention. 🎉")
        return "\n".join(lines) + "\n"
    decisions = _dedupe(decisions)
    vulnerable = [d for d in decisions if d.reachability != "not_applicable"]
    updates = [d for d in decisions if d.reachability == "not_applicable"]
    if vulnerable:
        lines += ["## Known vulnerabilities", "",
                  "| Risk | Package | Current | Touches your code? | Action | Target | Why |",
                  "|---|---|---|---|---|---|---|"]
    elif meta.get("advisories_checked", True):
        lines.append("No known vulnerabilities. 🎉")
    for d in vulnerable:
        lines.append(f"| {ICON.get(d.risk, '')} {d.risk} | {d.package} ({d.ecosystem}) | {d.current_version or '?'} "
                     f"| {REACH_LABEL.get(d.reachability, d.reachability)} | {d.action} "
                     f"| {d.target_version or '-'} | {_cell(d.rationale)} |")
    with_evidence = [d for d in vulnerable if d.evidence]
    if with_evidence:
        lines += ["", "## Evidence", ""]
        for d in with_evidence:
            lines.append(f"**{d.package}** ({REACH_LABEL.get(d.reachability, d.reachability)})")
            lines += [f"- `{e}`" for e in d.evidence]
            lines.append("")
    if updates:
        major = [d for d in updates if d.risk != "none"]
        routine = [d for d in updates if d.risk == "none"]
        lines += ["", f"## Other updates ({len(updates)}, no known advisories)", ""]
        if major:
            lines.append("**Major versions** (expect breaking changes, plan a migration): "
                         + ", ".join(f"{d.package} {d.current_version or '?'} -> {d.target_version or '?'}" for d in major))
            lines.append("")
        if routine:
            lines.append("**Routine**: "
                         + ", ".join(f"{d.package} {d.current_version or '?'} -> {d.target_version or '?'}" for d in routine))
    return "\n".join(lines).rstrip() + "\n"


def _dedupe(decisions: list[Decision]) -> list[Decision]:
    """The same package at the same version in two manifests (e.g. root and frontend) is one row."""
    seen, out = set(), []
    for d in decisions:
        key = (d.ecosystem, d.package, d.current_version, d.target_version)
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def to_json(summary: str, decisions: list[Decision], meta: dict) -> str:
    return json.dumps({"meta": meta, "summary": summary, "decisions": [d.to_dict() for d in decisions]}, indent=2)
