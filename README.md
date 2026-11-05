# Dependency-Triage-Agents
Your audit says 40 vulnerabilities. Maybe 3 actually touch your code. This agent finds which ones, shows the evidence, and suggests the fix.

## v0

Scans a repository's dependency manifests, looks up newer versions and known
vulnerabilities, and has Claude rank each one by risk with a recommended action.

```
manifests (package.json, requirements*.txt)
   -> latest versions (npm registry, PyPI)  +  advisories (OSV.dev)
   -> triage (Claude Opus 5.5, JSON-schema output; heuristic fallback)
   -> Markdown or JSON report
```

### Run it

```bash
pip install -e ".[dev]"
export ANTHROPIC_API_KEY=...        # or `ant auth login`
dep-triage path/to/repo             # Markdown report to stdout
dep-triage path/to/repo --format json -o triage.json
dep-triage path/to/repo --no-llm    # offline heuristics only, no API cost
dep-triage path/to/repo --fail-on high   # exit 1 for CI if anything is high or critical
python -m pytest -q                 # tests use mocked HTTP and a fake Claude client
```

Try it on `examples/sample-repo`, which pins a few versions with known advisories
(lodash 4.17.15, minimist 1.2.5, requests 2.25.0, Jinja2 2.11.2).

### What each decision means

| Field | Values |
|---|---|
| `risk` | `critical`, `high`, `medium`, `low`, `none`: risk of staying on the current version |
| `action` | `upgrade_now`, `upgrade_soon`, `schedule`, `monitor`, `ignore` |
| `target_version` | smallest version fixing all advisories, else latest |

### Design choices and v0 limits

- **Advisories come from OSV.dev**, which aggregates GitHub Security Advisories
  (the data behind Dependabot alerts) plus PyPA and others, with no auth. Pulling a
  repo's actual Dependabot alerts via the GitHub API is a natural next step.
- **One Claude call per run**, model `claude-opus-5-5`, effort `medium`,
  structured output via `output_config.format`, and `fallbacks: "default"` so a
  safety-classifier decline is retried server-side on another model. If the call
  fails for any reason (no credentials, API error, refusal), the CLI falls back to
  the heuristic triager instead of exiting.
- **No lockfile parsing yet.** npm versions are the lower bound of the declared
  range (`^4.17.15` -> 4.17.15), so the installed version may be newer. Python deps
  are only checked for advisories when pinned with `==`.
- **Ecosystems:** npm and PyPI only.
- **Read-only.** It never edits manifests or opens PRs.

### Next steps (not in v0)

1. **Reachability (the core goal above):** search the repo's source for where each
   vulnerable package is imported and used, and have Claude judge with file:line evidence
   whether the vulnerable code path is actually reachable.
2. Lockfiles (`package-lock.json`, `poetry.lock`, `uv.lock`) for exact installed versions.
3. GitHub Dependabot alerts and open Dependabot PRs as an input source.
4. More ecosystems (Go, Maven, Cargo).
5. Changelog/release-notes lookup so Claude can judge breaking-change risk on major bumps.
6. Optional action step: open an upgrade PR for `upgrade_now` items.
