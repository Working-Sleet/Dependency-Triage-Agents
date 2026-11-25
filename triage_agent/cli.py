from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import manifests, reachability, report, sources, triage


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dep-triage", description=__doc__ or "Triage a repo's dependency updates.")
    p.add_argument("path", nargs="?", default=".", help="repository root to scan (default: .)")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--no-reachability", action="store_true",
                   help="skip searching the repo's source for where vulnerable packages are used")
    p.add_argument("--no-llm", action="store_true", help="use offline heuristic triage instead of Claude")
    p.add_argument("--model", default=os.environ.get("DEP_TRIAGE_MODEL") or triage.MODEL,
                   help="opus (default, best verdicts), sonnet (about half the cost), haiku (cheapest, "
                        "good for test runs), or a full model id. Env var DEP_TRIAGE_MODEL sets the default.")
    p.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--fail-on", choices=triage.RISKS[:-1],
                   help="exit 1 if any decision is at or above this risk (for CI)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    args.model = triage.MODEL_ALIASES.get(args.model, args.model)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    found = manifests.find_manifests(root)
    deps = manifests.scan(root)
    print(f"Found {len(deps)} dependencies in {len(found)} manifest(s); querying registries and OSV...",
          file=sys.stderr)
    findings = [f for f in sources.gather(deps) if f.needs_triage]
    if not args.no_reachability:
        for f in findings:
            if f.advisories:
                text = " ".join(a.summary + " " + a.details for a in f.advisories)
                f.usage = reachability.find_usage(root, f.dependency, text).to_dict()

    triager = "heuristics"
    llm_error = None
    if not deps:
        print("warning: no package.json or requirements*.txt found; nothing was checked", file=sys.stderr)
        summary, decisions = (
            "No supported dependency manifests found, so nothing was checked. "
            "This tool reads package.json (npm) and requirements*.txt (PyPI).", [])
    elif not findings:
        summary, decisions = "All dependencies are current with no known advisories.", []
    elif args.no_llm:
        summary, decisions = triage.heuristic_triage(findings)
    else:
        # Only packages with advisories need Claude's judgment. Plain version bumps are
        # ranked by rules, which keeps the request (and the bill) small on big repos.
        vulnerable = [f for f in findings if f.advisories]
        plain = [triage.heuristic_decision(f) for f in findings if not f.advisories]
        if not vulnerable:
            summary, decisions = triage.heuristic_triage(findings)
            summary = summary.replace("(heuristic triage, no LLM)", "(no advisories, so Claude wasn't needed)")
        else:
            print(f"Asking {args.model} about {len(vulnerable)} vulnerable package(s); this can take a minute or two...",
                  file=sys.stderr)
            try:
                summary, decisions = triage.claude_triage(vulnerable, model=args.model, effort=args.effort)
                decisions += sorted(plain, key=lambda d: triage.RISK_ORDER[d.risk])
                triager = args.model
            except Exception as e:  # credentials missing, API error, refusal: degrade, don't die
                print(f"warning: Claude triage failed ({e}); falling back to heuristics", file=sys.stderr)
                llm_error = str(e)[:300]
                summary, decisions = triage.heuristic_triage(findings)

    meta = {"root": str(root), "manifests": len(found), "dependencies": len(deps), "triager": triager,
            "advisories_checked": bool(deps) and sources.advisory_error is None, "llm_error": llm_error}
    render = report.to_json if args.format == "json" else report.to_markdown
    out = render(summary, decisions, meta)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    if args.fail_on:
        limit = triage.RISK_ORDER[args.fail_on]
        if any(triage.RISK_ORDER[d.risk] <= limit for d in decisions):
            return 1
    return 0
