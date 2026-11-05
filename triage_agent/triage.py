"""Turn findings into risk-ranked decisions.

Two triagers share one output shape:
- `claude_triage`: one Claude call over all findings, constrained to a JSON schema.
- `heuristic_triage`: offline rules (advisory severity + semver bump size). Used
  with --no-llm, and as the fallback if the Claude call fails or is refused.
"""
from __future__ import annotations

import json
import re

from packaging.version import InvalidVersion, Version

from .models import Decision, Finding

MODEL = "claude-opus-5-5"
RISKS = ["critical", "high", "medium", "low", "none"]
ACTIONS = ["upgrade_now", "upgrade_soon", "schedule", "monitor", "ignore"]
RISK_ORDER = {r: i for i, r in enumerate(RISKS)}

SYSTEM_PROMPT = """You triage dependency updates for a software repository.

You receive a JSON list of dependencies that are outdated and/or have known
advisories (from OSV.dev). For each one, decide:
- risk: how much risk the CURRENT version poses (critical/high/medium/low/none).
  Advisory severity dominates; weigh whether it is a dev-only dependency and
  whether the advisory plausibly applies. Plain staleness with no advisory is
  usually low or none.
- action: upgrade_now (fix shipped, real exposure), upgrade_soon, schedule
  (routine update, e.g. a major bump needing migration work), monitor (advisory
  without a fix yet), or ignore.
- target_version: the smallest version that fixes all listed advisories if any,
  otherwise the latest version; null if no version is appropriate.
- rationale: one or two sentences a reviewer can act on. Mention breaking-change
  risk for major-version bumps.

Return one decision per input dependency, plus a short overall summary.
Base every claim on the data given; do not invent advisories or versions."""

_NULLABLE_STR = {"anyOf": [{"type": "string"}, {"type": "null"}]}
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "decisions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "package": {"type": "string"},
                    "ecosystem": {"type": "string"},
                    "current_version": _NULLABLE_STR,
                    "risk": {"type": "string", "enum": RISKS},
                    "action": {"type": "string", "enum": ACTIONS},
                    "target_version": _NULLABLE_STR,
                    "rationale": {"type": "string"},
                },
                "required": ["package", "ecosystem", "current_version", "risk", "action", "target_version", "rationale"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["summary", "decisions"],
    "additionalProperties": False,
}


class TriageError(RuntimeError):
    pass


# ---------------------------------------------------------------- heuristic

def _major(v: str | None) -> int | None:
    m = re.match(r"v?(\d+)", v or "")
    return int(m.group(1)) if m else None


def _version(s: str | None) -> Version | None:
    try:
        return Version(s) if s else None
    except InvalidVersion:
        return None


def _min_fix(finding: Finding) -> str | None:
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


def heuristic_decision(f: Finding) -> Decision:
    d = f.dependency
    sev = {a.severity for a in f.advisories}
    fix = _min_fix(f)
    if f.advisories:
        if "CRITICAL" in sev:
            risk = "critical"
        elif "HIGH" in sev:
            risk = "high"
        elif "MODERATE" in sev or "UNKNOWN" in sev:
            risk = "medium"
        else:
            risk = "low"
        if d.dev and risk in ("critical", "high"):
            risk = "medium"
        if fix:
            action = "upgrade_now" if risk in ("critical", "high") else "upgrade_soon"
        else:
            action = "monitor"
        ids = ", ".join(a.id for a in f.advisories)
        why = f"{len(f.advisories)} advisor{'y' if len(f.advisories) == 1 else 'ies'} ({ids}); "
        why += f"fixed in {fix}." if fix else "no fixed version published yet."
        if d.dev:
            why += " Dev-only dependency, so exposure is lower."
        return Decision(d.name, d.ecosystem, d.version, risk, action, fix or f.latest, why)
    cur, new = _major(d.version), _major(f.latest)
    if cur is not None and new is not None and new > cur:
        return Decision(d.name, d.ecosystem, d.version, "low", "schedule", f.latest,
                        f"Major update {d.version} -> {f.latest}; expect breaking changes, plan a migration.")
    return Decision(d.name, d.ecosystem, d.version, "none", "monitor" if not f.outdated else "schedule", f.latest,
                    f"Routine update {d.version} -> {f.latest}, no known advisories.")


def heuristic_triage(findings: list[Finding]) -> tuple[str, list[Decision]]:
    decisions = sorted((heuristic_decision(f) for f in findings), key=lambda x: RISK_ORDER[x.risk])
    n_vuln = sum(1 for f in findings if f.advisories)
    return (f"{len(findings)} dependencies need attention, {n_vuln} with known advisories "
            "(heuristic triage, no LLM).", decisions)


# ---------------------------------------------------------------- Claude

def claude_triage(findings: list[Finding], client=None, model: str = MODEL,
                  effort: str = "medium") -> tuple[str, list[Decision]]:
    import anthropic

    client = client or anthropic.Anthropic()
    payload = [f.to_dict() for f in findings]
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        system=SYSTEM_PROMPT,
        output_config={"effort": effort, "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}},
        messages=[{"role": "user", "content": "Findings:\n" + json.dumps(payload, indent=1)}],
    )
    if response.stop_reason == "refusal":
        raise TriageError("Claude declined the triage request")
    if response.stop_reason == "max_tokens":
        raise TriageError("Claude's response was cut off (max_tokens)")
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise TriageError("No text block in Claude's response")
    data = json.loads(text)
    decisions = [Decision(**d) for d in data["decisions"]]
    decisions.sort(key=lambda x: RISK_ORDER.get(x.risk, 99))
    return data["summary"], decisions
