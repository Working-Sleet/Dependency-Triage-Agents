# Dependency-Triage-Agents
Your audit says 40 vulnerabilities. Maybe 3 actually touch your code. This agent finds which ones, shows the evidence, and suggests the fix.

## v0

Scans a repository's dependency manifests, looks up newer versions and known
vulnerabilities, finds where your code uses each vulnerable package, and has
Claude rank each one by risk with a recommended action and file:line evidence.

```
manifests (package.json, requirements*.txt)
   -> latest versions (npm registry, PyPI)  +  advisories (OSV.dev)
   -> reachability: imports and call sites of each vulnerable package in your source
   -> triage (Claude Opus 5.5 by default, JSON-schema output; heuristic fallback)
   -> Markdown or JSON report
```

### Run it

```bash
pip install -e ".[dev]"
export ANTHROPIC_API_KEY=...        # or `ant auth login`
dep-triage path/to/repo             # Markdown report to stdout
dep-triage path/to/repo --format json -o triage.json
dep-triage path/to/repo --no-llm    # offline heuristics only, no API cost
dep-triage path/to/repo --no-reachability   # skip the source-code search
dep-triage path/to/repo --fail-on high   # exit 1 for CI if anything is high or critical
python -m pytest -q                 # tests use mocked HTTP and a fake Claude client
```

Try it on `examples/sample-repo`. It pins five packages with known advisories,
but its code only uses three of them: `src/server.js` calls `_.template` on user
input (lodash's command-injection advisory) and redirects to a user-supplied URL
(express), and `app.py` calls `requests.get`. Jinja2 and minimist are never
imported, so they should drop to low risk.

### What each decision means

| Field | Values |
|---|---|
| `risk` | `critical`, `high`, `medium`, `low`, `none`: risk of staying on the current version |
| `action` | `upgrade_now`, `upgrade_soon`, `schedule`, `monitor`, `ignore` |
| `target_version` | smallest version fixing all advisories, else latest |
| `reachability` | `reachable`, `likely_reachable`, `unlikely`, `not_used`, `unknown` (`not_applicable` with no advisories) |
| `evidence` | up to 3 `path:line: why it matters` strings from your source |

### How reachability works

For each package with an advisory, the agent searches your JS/TS and Python
source for imports of it (`require`, `import`, `from x import`), records the
names those imports bind, and collects the lines that call them. In the same files it
also flags calls to any function the advisory names (e.g. `res.redirect()`),
which catches objects a framework hands you at runtime, like express's `res`. Claude reads
those lines next to the advisory text, which usually names the affected
function or option, and decides whether your code reaches it. Without Claude
(`--no-llm`), a package that is never imported drops to low risk, and a call
to a method the advisory names is marked `likely_reachable`. Test files (`*.spec.ts`,
`test_*.py`, `tests/`, `cypress/` and similar) never count as reaching a vulnerability, and a package
imported only by tests drops to low risk.

It is a text search, not a call graph: it misses dynamic imports, framework
auto-loading, and use through other packages. That's why the prompt prefers
`likely_reachable`/`unknown` over `unlikely` when the evidence is thin.

### Design choices and v0 limits

- **Advisories come from OSV.dev**, which aggregates GitHub Security Advisories
  (the data behind Dependabot alerts) plus PyPA and others, with no auth. Pulling a
  repo's actual Dependabot alerts via the GitHub API is a natural next step.
- **One Claude call per run**, covering only the packages with advisories. Default model
  `claude-opus-5-5`; pick another with `--model sonnet` (about half the cost) or
  `--model haiku` (cheapest, fine for test runs, no server-side fallback). Set
  `DEP_TRIAGE_MODEL=haiku` to make that the default on your machine. Effort `medium`,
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

1. Deeper reachability: follow calls across files and into transitive dependencies.
2. Lockfiles (`package-lock.json`, `poetry.lock`, `uv.lock`) for exact installed versions.
3. GitHub Dependabot alerts and open Dependabot PRs as an input source.
4. More ecosystems (Go, Maven, Cargo).
5. Changelog/release-notes lookup so Claude can judge breaking-change risk on major bumps.
6. Optional action step: open an upgrade PR for `upgrade_now` items.
