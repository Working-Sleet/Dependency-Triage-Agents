"""triage <repo_path> [--json out.json]: rank a repo's vulnerable dependencies by whether its code uses them."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import manifests, notes, rank, reachability, report, sources
from .cache import Cache


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="triage", description=__doc__)
    p.add_argument("path", nargs="?", default=".", help="repository root to scan (default: .)")
    p.add_argument("--json", metavar="FILE", help="also write the full results as JSON to FILE")
    p.add_argument("--markdown", metavar="FILE", help="also write a Markdown report to FILE")
    p.add_argument("--no-llm", action="store_true",
                   help="skip Claude's fix notes, so no API key is needed (the ranking is the same either way)")
    p.add_argument("--top", type=int, default=5, help="how many top findings get a Claude fix note (default 5)")
    p.add_argument("--model", default=os.environ.get("DEP_TRIAGE_MODEL") or notes.MODEL,
                   help="sonnet (default), opus (strongest, priciest), haiku (cheapest), or a full model id. "
                        "Env var DEP_TRIAGE_MODEL sets the default.")
    p.add_argument("--effort", default="low", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--cache-dir", default=".cache", help="where OSV/registry responses are cached (default .cache)")
    p.add_argument("--no-cache", action="store_true", help="don't read or write the cache")
    p.add_argument("--no-reachability", action="store_true", help="skip the source scan (every usage is unknown)")
    p.add_argument("--fail-on", choices=rank.RISKS,
                   help="exit 1 if any finding is at or above this risk (for CI)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # a Windows console can't print every character in source lines
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args.model = notes.MODEL_ALIASES.get(args.model, args.model)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    found = manifests.find_manifests(root)
    deps = manifests.scan(root)
    if not deps:
        print("warning: no package.json or requirements*.txt found; nothing was checked", file=sys.stderr)
    else:
        print(f"Found {len(deps)} dependencies in {len(found)} manifest(s); querying OSV and registries...",
              file=sys.stderr)
    cache = Cache(None if args.no_cache else args.cache_dir)
    findings = sources.gather(deps, cache=cache) if deps else []

    for f in findings:
        if f.advisories:
            if args.no_reachability:
                f.usage = {"status": "unknown", "reason": "usage not checked", "usages": [], "files": []}
            else:
                text = " ".join(a.summary + " " + a.details for a in f.advisories)
                f.usage = reachability.find_usage(root, f.dependency, text).to_dict()
                if f.dependency.transitive:
                    f.usage = reachability.transitive_usage(root, f.dependency, f.usage)

    if not args.no_reachability:
        reachability.mark_required_by(root, findings)

    rows = rank.rank(findings)  # deterministic; everything below only annotates it

    notes_by, notes_error = None, None
    top = rows[:max(args.top, 0)]
    if top and not args.no_llm:
        print(f"Asking {args.model} for fix notes on the top {len(top)} finding(s)...", file=sys.stderr)
        try:
            notes.write_fix_notes(top, model=args.model, effort=args.effort)
            notes_by = args.model
        except Exception as e:  # no key, API error, refusal: keep the ranking, skip the notes
            notes_error = str(e)[:300]
            print(f"warning: Claude fix notes failed ({notes_error}); the ranking is unaffected", file=sys.stderr)

    other = sorted(({"package": f.dependency.name, "ecosystem": f.dependency.ecosystem,
                     "version": f.dependency.version, "latest": f.latest, "manifest": f.dependency.manifest}
                    for f in findings if f.outdated and not f.advisories), key=lambda u: u["package"].lower())
    other = list({(u["ecosystem"], u["package"], u["version"]): u for u in other}.values())
    unchecked = [{"package": d.name, "ecosystem": d.ecosystem, "spec": d.spec, "manifest": d.manifest}
                 for d in deps if not d.version]
    # the folder name only, so a report someone shares doesn't leak their local paths
    meta = {"root": root.name or str(root), "manifests": len(found), "dependencies": len(deps),
            "checked": len(deps) - len(unchecked), "unchecked": len(unchecked),
            "advisories_checked": bool(deps) and sources.advisory_error is None,
            "fix_notes_by": notes_by, "notes_error": notes_error}

    sys.stdout.write(report.to_text(rows, meta, other))
    if args.json:
        Path(args.json).write_text(report.to_json(rows, meta, other, unchecked), encoding="utf-8")
        print(f"Wrote {args.json}", file=sys.stderr)
    if args.markdown:
        Path(args.markdown).write_text(report.to_markdown(rows, meta, other), encoding="utf-8")
        print(f"Wrote {args.markdown}", file=sys.stderr)

    if args.fail_on:
        limit = rank.RISK_ORDER[args.fail_on]
        if any(rank.RISK_ORDER[r.risk] <= limit for r in rows):
            return 1
    return 0
