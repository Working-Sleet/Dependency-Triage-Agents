"""Turn findings into risk-ranked decisions.

Two triagers share one output shape:
- `claude_triage`: one Claude call over the findings with advisories, constrained to a JSON schema
  (the CLI ranks plain version bumps with the rules, so big repos stay cheap).
- `heuristic_triage`: offline rules (advisory severity, whether the package is
  imported at all, semver bump size). Used
  with --no-llm, and as the fallback if the Claude call fails or is refused.
"""
from __future__ import annotations

import json
import re

from packaging.version import InvalidVersion, Version

from . import reachability
from .models import Decision, Finding

# Opus 5.5 gives the best reachability verdicts and is the default. For cheap test runs,
# set DEP_TRIAGE_MODEL=haiku (about 1/40 of Opus per token) or pass --model haiku.
MODEL = "claude-opus-5-5"
MODEL_ALIASES = {"sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5", "haiku": "claude-haiku-5-5"}
# Haiku has no server-side refusal fallback; sending `fallbacks` to it would be rejected.
_NO_SERVER_FALLBACK = {"claude-haiku-5-5"}
RISKS = ["critical", "high", "medium", "low", "none"]
ACTIONS = ["upgrade_now", "upgrade_soon", "schedule", "monitor", "ignore"]
RISK_ORDER = {r: i for i, r in enumerate(RISKS)}
REACHABILITY = ["reachable", "likely_reachable", "unlikely", "not_used", "unknown", "not_applicable"]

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
- reachability, for dependencies with advisories (use not_applicable otherwise):
  does the repository's own code reach the vulnerable code path? Each such
  dependency has a `usage` object: the import statements, the lines that use
  the imported names (kind "use"), and, in the same files, calls to functions
  the advisory itself names (kind "advisory_call", e.g. `res.redirect(` on an
  object express passes to a handler), as file/line/code. Compare that code with the advisory
  `details`, which often name the affected function, option or input.
  - reachable: the code calls the affected function/feature (cite the line).
  - likely_reachable: the package is used in a way the advisory plausibly
    covers, but the evidence doesn't show the exact call.
  - unlikely: the package is used, but only features the advisory doesn't touch.
  - not_used: no import anywhere (`usage.imported` is false).
  - unknown: the advisory or the evidence is too vague to tell.
  Text search misses dynamic imports, framework auto-loading and use by other
  packages, so prefer likely_reachable or unknown over unlikely when unsure.
- risk must reflect reachability: an unreachable vulnerability is a lower risk
  than the same advisory on a reachable path. Drop not_used packages to low
  and suggest removing them if nothing needs them.
- evidence: up to 3 strings of the form "path:line: why this line matters".
  Only cite lines that appear in `usage`. Empty list when there is nothing to cite.
- rationale: one or two sentences a reviewer can act on. Say what the
  vulnerable code path is and whether this repo hits it. Mention
  breaking-change risk for major-version bumps.

Return one decision per input dependency, plus a short overall summary that says
how many of the vulnerable packages actually touch this code.
Base every claim on the data given; do not invent advisories, versions or lines."""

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
                    "reachability": {"type": "string", "enum": REACHABILITY},
                    "evidence": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["package", "ecosystem", "current_version", "risk", "action", "target_version",
                             "rationale", "reachability", "evidence"],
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


def _advisory_hits(f: Finding) -> list[dict]:
    """App-code usage lines that call a function the advisory names as code (`foo()` or `x.foo`).

    Plain prose words don't count ("object", "string" appear in most advisories), and
    neither do test files, which never put the vulnerable path in front of users."""
    text = " ".join(a.summary + " " + a.details for a in f.advisories)
    named = {n.lower() for n in reachability.advisory_function_names(text)}
    hits = []
    for u in f.usage["usages"] if f.usage else []:
        if reachability.is_test_file(u["file"]):
            continue
        if u["kind"] == "advisory_call":
            hits.append(u)
        elif u["kind"] == "use":
            called = re.findall(r"\.([A-Za-z_$][\w$]*)\s*\(", u["code"])
            if any(n.lower() in named for n in called):
                hits.append(u)
    return hits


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
        why += f"fixed in {fix}." if fix else "no fixed version published yet, so consider replacing it."
        if d.dev:
            why += " Dev-only dependency, so exposure is lower."
        reach, evidence = "unknown", []
        if f.usage is not None:
            if not f.usage["imported"]:
                reach, risk = "not_used", "low"
                action = "schedule" if fix else "monitor"
                why += " Not imported anywhere in this repo's source; remove it if nothing else needs it."
            elif all(reachability.is_test_file(p) for p in f.usage["files"]):
                reach, risk = "unlikely", "low"
                action = "schedule" if fix else "monitor"
                evidence = [f"{u['file']}:{u['line']}: {u['code']}" for u in f.usage["usages"][:3]]
                why += " Only imported by test code, so production users can't reach it."
            else:
                hits = _advisory_hits(f)
                rest = sorted((u for u in f.usage["usages"] if u not in hits),
                              key=lambda u: (reachability.is_test_file(u["file"]), u["kind"] == "import"))
                ranked = hits + rest
                evidence = [f"{u['file']}:{u['line']}: {u['code']}" for u in ranked[:3]]
                if hits:
                    reach = "likely_reachable"
                    why += " Your code calls a function the advisory names; see evidence."
                else:
                    why += f" Imported in {len(f.usage['files'])} file(s); check whether the affected feature is used."
        return Decision(d.name, d.ecosystem, d.version, risk, action, fix or f.latest, why, reach, evidence)
    cur, new = _major(d.version), _major(f.latest)
    if cur is not None and new is not None and new > cur:
        return Decision(d.name, d.ecosystem, d.version, "low", "schedule", f.latest,
                        f"Major update {d.version} -> {f.latest}; expect breaking changes, plan a migration.",
                        "not_applicable")
    return Decision(d.name, d.ecosystem, d.version, "none", "monitor" if not f.outdated else "schedule", f.latest,
                    f"Routine update {d.version} -> {f.latest}, no known advisories.", "not_applicable")


def heuristic_triage(findings: list[Finding]) -> tuple[str, list[Decision]]:
    decisions = sorted((heuristic_decision(f) for f in findings), key=lambda x: RISK_ORDER[x.risk])
    vuln = [f for f in findings if f.advisories]
    used = sum(1 for f in vuln if f.usage is None or f.usage["imported"])
    summary = f"{len(findings)} dependencies need attention, {len(vuln)} with known advisories"
    if any(f.usage is not None for f in vuln):
        summary += f", of which {used} {'is' if used == 1 else 'are'} imported by your code"
    return summary + " (heuristic triage, no LLM).", decisions


# ---------------------------------------------------------------- Claude

def claude_triage(findings: list[Finding], client=None, model: str = MODEL,
                  effort: str = "medium") -> tuple[str, list[Decision]]:
    import anthropic

    client = client or anthropic.Anthropic()
    model = MODEL_ALIASES.get(model, model)
    payload = [f.to_dict() for f in findings]
    fallback = {} if model in _NO_SERVER_FALLBACK else {
        "betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        **fallback,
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
