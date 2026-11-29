# Dependency-Triage-Agents
Your audit says 40 vulnerabilities. Maybe 3 actually touch your code. This tool finds which ones, shows the evidence, and tells you the fix.

Dependabot flags everything. This ranks each vulnerable dependency by how severe it is
**and whether your code actually imports it**, so the ones you really need to fix come first.

```
manifests (package.json, requirements*.txt)
   -> advisories (OSV.dev, cached in .cache/)
   -> usage scan: is each vulnerable package imported? where? (file:line)
   -> deterministic ranking: severity x usage, dev deps lower
   -> optional: Claude writes a short fix note for the top findings
   -> table on screen, plus --json / --markdown files
```

## Run it

```bash
pip install -e ".[dev]"
triage path/to/repo --no-llm                 # free: no API key, no Claude
triage path/to/repo --no-llm --json out.json # also write the full results as JSON
triage path/to/repo                          # adds Claude fix notes for the top 5 (needs ANTHROPIC_API_KEY)
python -m pytest -q                          # tests mock OSV and Claude; no network, no key
python scripts/compare_osv.py path/to/repo   # check batched OSV lookups match one-at-a-time ones
```

OSV lookups go through `sources.query_osv_batch(pairs)`: `POST /v1/querybatch` in chunks of up
to 1000, following `next_page_token`, 10s timeout, and a clear `OSVError` on a timeout or non-200.
`sources.query_osv(name, version)` does one package at a time, for debugging.

`dep-triage` still works as another name for the same command.

| Option | What it does |
|---|---|
| `--json FILE` | write every finding, the score breakdown and evidence as JSON |
| `--markdown FILE` | write a Markdown report |
| `--no-llm` | skip the fix notes, so no API key is needed. **The ranking is identical either way.** |
| `--top N` | how many top findings get a Claude fix note (default 5) |
| `--model` | `opus` (default), `sonnet`, `haiku` or a full model id. `DEP_TRIAGE_MODEL` sets the default |
| `--cache-dir DIR`, `--no-cache` | where OSV and registry responses are cached (default `.cache`, one day) |
| `--fail-on RISK` | exit 1 if anything is at or above `critical`/`high`/`medium`/`low` (for CI) |

The API key is read from the `ANTHROPIC_API_KEY` environment variable only
(PowerShell: `$env:ANTHROPIC_API_KEY="..."`). `.env` and `.cache` are in `.gitignore`.

## How it ranks

`score = severity x usage weight x transitive factor x dev factor`, highest first.

- **Severity** (0-10): the highest CVSS v3 base score among the package's OSV advisories,
  computed from the vector. If an advisory has no v3 vector, its label stands in:
  CRITICAL 9.5, HIGH 8.0, MODERATE 5.5, LOW 2.0, none at all 5.0.
- **Usage weight**: imported 1.0, unknown 0.6, imported only by tests 0.4, not imported 0.2.
- **Transitive factor**: 0.5 for a package that only a lockfile installs. Your code can't import
  it, so it borrows the usage of the direct dependency that pulls it in, at half weight (a used
  transitive critical, 9.8 x 0.5 = 4.9, still ranks above an unused direct one, 9.8 x 0.2 = 1.96).
  If your code imports it anyway, it counts in full.
- **Dev factor**: 0.5 for `devDependencies`, files like `requirements-dev.txt`, and transitive
  packages that only dev dependencies install.
- **Ties** go to packages whose app code calls a function the advisory names ("Calls it?"),
  then to higher severity, then by name.
- **Risk** comes from the score: 9+ critical, 7+ high, 4+ medium, else low.
- **Fix**: the smallest version that fixes every advisory, staying on your release line
  where OSV lists one (`(major)` means it's a new major version).

Claude never sees the ranking logic and can't change it: after ranking, the top N
packages go to Claude, which only writes a one-to-three sentence fix note for each.
If that call fails, you get the same report without notes.

## How usage is checked

- **Python**: every `.py` file is parsed with `ast`. It finds `import x`, `from x import y`,
  `importlib.import_module("x")`, then the lines that use the imported names, and calls
  to functions the advisory names. Distribution names are mapped to import names
  (`PyYAML` -> `yaml`, `beautifulsoup4` -> `bs4`, `Pillow` -> `PIL`, ...). Files that
  don't parse (e.g. Python 2) fall back to a line search.
- **JS/TS**: `require("x")`, `import ... from "x"`, `import "x"` and `import("x")`,
  including subpaths like `lodash/merge`, then the lines that use what was imported.
- **Scope**: each manifest covers its own folder and below, minus subfolders that have their
  own manifest (e.g. `frontend/package.json`, or one `requirements.txt` per sub-app).
- **Usage status**:
  - `imported`: with file:line examples. Tests (`tests/`, `*.spec.ts`, `test_*.py`...) don't count
    as app code (weight 0.4), and an import whose names are never used weighs like unknown (0.6).
  - `unknown`: no import, but the package is
    - named in a string in source code (Django `INSTALLED_APPS`, `grunt.loadNpmTasks("...")`),
    - required by a package your code imports (urllib3 via requests), using the registry's
      dependency list for the latest release, up to 3 levels,
    - named in `package.json` scripts, a Procfile, Dockerfile, CI workflow, pre-commit, tox/pytest
      or `[tool.*]` config (CLI tools and plugins). Dev tooling ones rank like dev deps,
    - an `@types/` package, or the folder has no source files in that language.
  - `not_imported`: none of the above. Often it can simply be removed.

See [RESULTS.md](RESULTS.md) for runs on juice-shop, pygoat, NodeGoat and DefectDojo (with and without lockfiles), and the false positives they turned up.

It's a static scan, not a call graph: it doesn't follow calls across files or into other packages.

## Limits

- **Lockfiles**: `package-lock.json` v2/v3 next to a `package.json` gives exact installed
  versions ("From: lockfile") and adds the transitive npm packages it installs ("Dep: via express").
  For Python, `poetry.lock` or a fully pinned requirements file in the same folder gives exact
  versions. Other formats (`yarn.lock`, `pnpm-lock.yaml`, `uv.lock`, package-lock v1) aren't read.
- **Without a lockfile**, a range like `^4.17.15` or `>=2.0` is checked at the lowest version it
  allows ("From: range floor"), the worst case the manifest permits. The installed version may be
  newer. Specs with no lower bound (`*`, `<3`, git or file links) aren't checked and are counted
  in the output.
- **Transitive Python packages** aren't listed (only npm lockfiles add them).
- **npm and PyPI only.**
- **Read-only.** It never edits manifests or opens PRs.

## Next steps

1. More lockfiles (`yarn.lock`, `pnpm-lock.yaml`, `uv.lock`) and transitive Python packages.
2. Deeper reachability: follow calls across files and into transitive dependencies.
3. More ecosystems (Go, Maven, Cargo).
4. GitHub Dependabot alerts as an input, and upgrade PRs for the top findings.
