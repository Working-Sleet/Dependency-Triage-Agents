from __future__ import annotations

import json

from .models import Decision

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "none": "⚪"}


def to_markdown(summary: str, decisions: list[Decision], meta: dict) -> str:
    lines = ["# Dependency triage report", "",
             f"Scanned `{meta['root']}`: {meta['dependencies']} dependencies in {meta['manifests']} manifest(s). "
             f"Triage by {meta['triager']}.", "", summary, ""]
    if not decisions:
        lines.append("Nothing needs attention. 🎉")
        return "\n".join(lines) + "\n"
    lines += ["| Risk | Package | Current | Action | Target | Why |", "|---|---|---|---|---|---|"]
    for d in decisions:
        why = d.rationale.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {ICON.get(d.risk, '')} {d.risk} | {d.package} ({d.ecosystem}) | {d.current_version or '?'} "
                     f"| {d.action} | {d.target_version or '-'} | {why} |")
    return "\n".join(lines) + "\n"


def to_json(summary: str, decisions: list[Decision], meta: dict) -> str:
    return json.dumps({"meta": meta, "summary": summary, "decisions": [d.to_dict() for d in decisions]}, indent=2)
