"""Plain-English fix notes from Claude, written AFTER the deterministic ranking.

Claude never sees the other packages, never changes a score or the order, and its
output only fills `Ranked.fix_note`. If the call fails, the report is the same
minus the notes.
"""
from __future__ import annotations

import json

from .models import Ranked

# Sonnet 5.5 is the default: fix notes are a light task, so it keeps a first try cheap.
# Pass --model opus for the strongest notes, or --model haiku (or DEP_TRIAGE_MODEL=haiku) for the cheapest.
MODEL = "claude-sonnet-5-5"
MODEL_ALIASES = {"sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5", "haiku": "claude-haiku-5-5"}
# Haiku has no server-side refusal fallback; sending `fallbacks` to it would be rejected.
_NO_SERVER_FALLBACK = {"claude-haiku-5-5"}

SYSTEM_PROMPT = """You write short fix notes for vulnerable dependencies.

A deterministic tool has already found and ranked these packages. Do not re-rank
them or argue with the score. For each package, write a note of 1 to 3 plain-English
sentences a developer can act on:
- what the vulnerability lets an attacker do, in everyday words;
- whether the evidence shows this repo uses the affected feature (cite a file:line
  from `evidence` only if it is there; if usage is "not_imported", say it looks
  unused and can probably be removed);
- the fix: upgrade to `fixed_version`, and say so if that is a new major version
  (expect breaking changes). If there is no fixed version, suggest a mitigation
  or a replacement.
Use only the data given. Do not invent versions, functions or file lines."""

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "notes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"package": {"type": "string"}, "note": {"type": "string"}},
                "required": ["package", "note"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["notes"],
    "additionalProperties": False,
}


class NotesError(RuntimeError):
    pass


def _payload(r: Ranked) -> dict:
    return {
        "package": r.package, "ecosystem": r.ecosystem, "version": r.version, "dev": r.dev,
        "usage": r.usage, "usage_detail": r.usage_detail, "evidence": r.evidence,
        "fixed_version": r.fixed_version,
        "advisories": [{"id": a["id"], "summary": a["summary"], "severity": a["severity"]} for a in r.advisories],
    }


def write_fix_notes(top: list[Ranked], client=None, model: str = MODEL, effort: str = "low") -> int:
    """Fill `fix_note` on each of `top` in place. Returns how many notes were written."""
    if not top:
        return 0
    import anthropic

    client = client or anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from the environment
    model = MODEL_ALIASES.get(model, model)
    fallback = {} if model in _NO_SERVER_FALLBACK else {
        "betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    response = client.beta.messages.create(
        model=model,
        max_tokens=4000,
        **fallback,
        system=SYSTEM_PROMPT,
        output_config={"effort": effort, "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}},
        messages=[{"role": "user", "content": "Packages:\n" + json.dumps([_payload(r) for r in top], indent=1)}],
    )
    if response.stop_reason == "refusal":
        raise NotesError("Claude declined the request")
    if response.stop_reason == "max_tokens":
        raise NotesError("Claude's response was cut off (max_tokens)")
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise NotesError("No text block in Claude's response")
    by_name = {n["package"].lower(): n["note"].strip() for n in json.loads(text)["notes"]}
    written = 0
    for r in top:
        note = by_name.get(r.package.lower())
        if note:
            r.fix_note = note
            written += 1
    return written
