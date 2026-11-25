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
    if not decisions:
        if meta["dependencies"]:
            lines.append("Nothing needs attention. 🎉")
        return "\n".join(lines) + "\n"
    lines += ["| Risk | Package | Current | Touches your code? | Action | Target | Why |",
              "|---|---|---|---|---|---|---|"]
    for d in decisions:
        lines.append(f"| {ICON.get(d.risk, '')} {d.risk} | {d.package} ({d.ecosystem}) | {d.current_version or '?'} "
                     f"| {REACH_LABEL.get(d.reachability, d.reachability)} | {d.action} "
                     f"| {d.target_version or '-'} | {_cell(d.rationale)} |")
    with_evidence = [d for d in decisions if d.evidence]
    if with_evidence:
        lines += ["", "## Evidence", ""]
        for d in with_evidence:
            lines.append(f"**{d.package}** ({REACH_LABEL.get(d.reachability, d.reachability)})")
            lines += [f"- `{e}`" for e in d.evidence]
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def to_json(summary: str, decisions: list[Decision], meta: dict) -> str:
    return json.dumps({"meta": meta, "summary": summary, "decisions": [d.to_dict() for d in decisions]}, indent=2)
