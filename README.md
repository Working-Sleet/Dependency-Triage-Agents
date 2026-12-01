# Dependency Triage

[![CI](https://github.com/Working-Sleet/Dependency-Triage-Agents/actions/workflows/ci.yml/badge.svg)](https://github.com/Working-Sleet/Dependency-Triage-Agents/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Dependabot flags everything. This tells you which vulnerable dependencies your code actually uses.**

![triage ranking Juice Shop's vulnerable dependencies](docs/demo.gif)

*Juice Shop with its lockfile: 45 vulnerable packages, 32 of them transitive. The table below is the manifest-only run.*

`triage` finds a repo's vulnerable npm and PyPI dependencies, checks whether your code imports
each one (with `file:line` evidence), and ranks them so the ones that matter come first. The
ranking is deterministic. Claude can optionally add a short fix note to the top findings.

## Quick start

Needs Python 3.11+ and [pipx](https://pipx.pypa.io/).

```bash
pipx install git+https://github.com/Working-Sleet/Dependency-Triage-Agents
pipx ensurepath   # first time only, so the `triage` command is on your PATH

# Free: no API key, no Claude call
triage path/to/repo --no-llm

# Also write the full results to a file
triage path/to/repo --no-llm --json report.json --markdown report.md

# Adds Claude fix notes for the top 5 findings (uses Anthropic API credits)
export ANTHROPIC_API_KEY=...             # PowerShell: $env:ANTHROPIC_API_KEY="..."
triage path/to/repo
```

The ranking is the same with or without Claude. `--fail-on high` exits 1 when anything is
high or critical, for use in CI.

## Results on real repos

Live runs on three deliberately vulnerable or real-world apps ([full detail](RESULTS.md)):

| Repo | Vulnerable dependencies | Imported by the code |
|---|---|---|
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (Node) | 20 | 17 |
| [pygoat](https://github.com/adeyosemanputra/pygoat) (Python) | 35 | 13 |
| [DefectDojo 2.0.0](https://github.com/DefectDojo/django-DefectDojo) (Python + Node) | 25 | 13 |
| **Total** | **80** | **43: 46% fewer to act on** |

Reading lockfiles changes the picture again. On Juice Shop, exact installed versions removed
**7 false alarms** (packages whose installed version is already patched, including the #1
critical) and found **32 vulnerable transitive packages** that the manifest alone can't show
([lockfile results](RESULTS.md#lockfile-results-2026-11-29)).

## How it works

1. **Parse** `package.json`, `requirements*.txt` and `pyproject.toml`, plus `package-lock.json` and `poetry.lock` for exact and transitive versions.
2. **Look up** every package in one batched [OSV.dev](https://osv.dev) query (responses cached in `.cache/`).
3. **Scan usage**: Python with `ast`, JS/TS with import regexes, to find where each vulnerable package is imported.
4. **Rank** deterministically: CVSS severity x usage weight, lower for dev and transitive dependencies.
5. **Optionally** ask Claude for a one-to-three sentence fix note on the top findings.

## Limitations

- **Imported is not reachable.** "Imported" means your code loads the package, not that it calls
  the vulnerable function. On Juice Shop 17 of 20 are imported, but in an earlier keyed run (an
  older tool version that found 19 vulnerable packages on an older Juice Shop checkout) Claude
  judged only 7 of the 19 reachable. So the imported count is an upper bound.
- **`yarn.lock` isn't read yet** (nor `pnpm-lock.yaml`, `uv.lock` or package-lock v1). Without a
  lockfile, a range like `^4.17.15` is checked at its lowest allowed version ("range floor").
- **Templates aren't scanned.** Browser libraries loaded from HTML (DefectDojo's moment, jszip,
  bootstrap) show as "unknown" even though they are used.
- **"Calls it?" is noisy on big frameworks.** Django's many advisories name common functions like
  `HttpResponse()`. It only breaks ties.
- npm and PyPI only, static analysis only, and read-only: it never edits manifests or opens PRs.

## For engineers

### Options

| Option | What it does |
|---|---|
| `--json FILE` | write every finding, the score breakdown and evidence as JSON |
| `--markdown FILE` | write a Markdown report |
| `--no-llm` | skip the fix notes, so no API key is needed. **The ranking is identical either way.** |
| `--top N` | how many top findings get a Claude fix note (default 5) |
| `--model` | `sonnet` (default), `opus` (strongest, priciest), `haiku` (cheapest) or a full model id. `DEP_TRIAGE_MODEL` sets the default |
| `--cache-dir DIR`, `--no-cache` | where OSV and registry responses are cached (default `.cache`, one day) |
| `--fail-on RISK` | exit 1 if anything is at or above `critical`/`high`/`medium`/`low` (for CI) |

The API key is read from the `ANTHROPIC_API_KEY` environment variable only (see
[.env.example](.env.example)). `dep-triage` works as another name for `triage`.

### How it ranks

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

### How usage is checked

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

Lockfiles: `package-lock.json` v2/v3 next to a `package.json` gives installed versions
("From: lockfile") and adds the transitive npm packages it installs ("Dep: via express").
`poetry.lock` or a fully pinned requirements file does the same for Python versions.

### Development

```bash
git clone https://github.com/Working-Sleet/Dependency-Triage-Agents
cd Dependency-Triage-Agents
pip install -e ".[dev]"
python -m pytest -q      # OSV, registries and Claude are mocked: no network, no key
ruff check .
python scripts/compare_osv.py path/to/repo   # batched OSV lookups vs one at a time
```

## Next steps

1. More lockfiles (`yarn.lock`, `pnpm-lock.yaml`, `uv.lock`) and transitive Python packages.
2. Deeper reachability: follow calls across files and into dependencies.
3. More ecosystems (Go, Maven, Cargo).

## Built with

Built by Ahmad Murad, with [Claude Code](https://claude.com/claude-code) as a pair programmer.

## License

[MIT](LICENSE)
