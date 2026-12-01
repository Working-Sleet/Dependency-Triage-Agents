# Results on 3 public repos

## Lockfile results (2026-11-29)

Both repos ship a `package-lock.json` (juice-shop: v3 at the root and in `frontend/`;
NodeGoat: v2). "Before" is the tool without lockfile support (direct deps at the range floor),
"after" reads the installed versions and adds the transitive packages the lockfiles install.
Both were run with `--no-llm` in the cloud against the OSV.dev data export, because the OSV API
is blocked there; the juice-shop "before" count (20) matches Ahmad's live run above.
juice-shop at `bbcf269` (2026-11-28), NodeGoat at `c5cb68a`. Full output:
[results/lockfile/juice-shop.json](results/lockfile/juice-shop.json),
[results/lockfile/nodegoat.json](results/lockfile/nodegoat.json).

| Repo | Vulnerable before | Vulnerable after | Direct after | Transitive after | Transitive via an imported package |
|---|---|---|---|---|---|
| juice-shop | 20 | 45 | 13 | 32 | 19 |
| NodeGoat | 7 | 131 | 8 | 123 | 24 |

Risk counts, before -> after: juice-shop 3 critical / 9 high / 4 medium / 4 low ->
2 / 7 / 8 / 28; NodeGoat 0 / 4 / 2 / 1 -> 0 / 4 / 4 / 123. The extra rows are almost all
`low`, because a transitive package borrows its parent's usage at half weight (and 89 of
NodeGoat's 123 are dev-only, e.g. under nodemon, grunt and zaproxy).

What changed rank:

- **juice-shop: 7 direct findings went away** because the installed version is already fixed:
  sequelize (was #1, critical: floor 6.37.3, installed 6.37.8), @angular/common (#5) and
  @angular/router (#6) (floor 22.0.1, installed 22.2.3), lodash-es (#4: 4.17.21 -> 4.18.1),
  @angular/core (#14), vitest (#17), @angular/compiler (#20). The other 13 direct findings stay,
  each moving up 1-3 places (jsonwebtoken #2 -> #1, express-jwt #7 -> #4, js-yaml #8 -> #5).
- **juice-shop: new transitive rows near the top.** jws 0.2.6 (installed by jsonwebtoken) is #3,
  high, at full weight because `lib/insecurity.ts` requires `jws` itself. The old jsonwebtoken
  0.1.0 nested under express-jwt is #13 (medium, 9.5 x 0.5): your `require("jsonwebtoken")` loads
  the top-level 0.4.0, so the nested copy only gets express-jwt's usage at half weight.
  crypto-js via pdfkit, lodash 2.4.2 via sanitize-html and proxy-addr via express follow at 4.55.
- **NodeGoat: the top 6 don't change** (mongodb, body-parser, marked, swig, express, underscore),
  though 4 now show the installed version (mongodb 2.1.18 -> 2.2.36, body-parser 1.15.1 -> 1.18.3,
  express 4.13.4 -> 4.16.4, underscore 1.8.3 -> 1.9.1) with the same advisories.
  bson 1.0.9 via mongodb (#7, 4.9) and proxy-addr via express (#8) are the highest transitive ones.
- **NodeGoat: one new direct finding.** async `^2.0.0-rc.4` had a pre-release floor that OSV
  doesn't flag; the installed 2.6.1 is vulnerable (dev, test-only: #29, 1.56). grunt drops from
  #7 to #20 only because transitive rows with higher scores now sit above it.
- pygoat and DefectDojo 2.0.0 don't change: pygoat has no lockfile (its requirements are already
  pinned), and DefectDojo's frontend uses `yarn.lock`, which isn't read yet.

Fixed while running these: a package that only a dev dependency installs counts as dev even
when the lockfile marks it `optional` rather than `dev` (fsevents under nodemon), a nested copy
of a package isn't credited with your code's import of the top-level copy, and a transitive
package imported only by tests keeps the 0.4 test weight.

## Headline numbers (live runs, 2026-11-28)

All three ran on Ahmad's machine against the live OSV API with
`python -m triage_agent <repo> --no-llm` (free: no API key, no Claude call). The numbers below
are copied from those runs' output.

| Repo | Type | Vulnerable (X) | Imported (Y) | Unknown | Not imported |
|---|---|---|---|---|---|
| [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) | Node | 20 | 17 | 2 | 1 |
| [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) | Python | 35 | 13 | 16 | 6 |
| [DefectDojo/django-DefectDojo](https://github.com/DefectDojo/django-DefectDojo) at tag `2.0.0` | Python + Node | 25 | 13 | 12 | 0 |
| **Total** | | **80** | **43** | 30 | 7 |

- **Reduction:** (80 - 43) / 80 = **46.25%**. 37 of the 80 vulnerable dependencies aren't
  imported by the code.
- **Stricter count:** 1 of the 43 imports is test code only (vcrpy in DefectDojo). Counting only
  app code gives 42, a 47.5% reduction.
- **Tests:** 61 pytest tests, and all 61 pass (`python -m pytest -q`, 2026-11-28). 74 since lockfile support.
- **Batched OSV check:** on pygoat, `scripts/compare_osv.py` returned the same 729 vuln IDs
  batched (1.5s) and one at a time (37.1s): `MATCH`.

### False positives and false negatives seen in these runs

- **"Imported" is not "reachable" (over-counting Y).** Juice Shop has 17 of 20 imported, but some
  of the evidence is ordinary use that doesn't touch the vulnerable feature, such as Angular's
  `RouterModule.forRoot`. An earlier keyed Claude run (older tool version and Juice Shop checkout, 19 vulnerable at the time) judged only 7 of those 19 reachable. So Y is an
  upper bound on what really matters.
- **"Calls it?" is noisy on big frameworks.** Django matches `HttpResponse()` and
  `forms.CharField(...)`, because its 21 to 96 advisories name many functions.
- **Possible false negatives (under-counting).** These runs checked ranges at their lowest allowed
  version and didn't check npm transitive dependencies. Lockfile support has since fixed both
  where a `package-lock.json` exists (see [Lockfile results](#lockfile-results-2026-11-29)).
  `yarn.lock` still isn't read.
  DefectDojo's browser libraries (moment, jszip, bootstrap, datatables.net) are "unknown" because
  HTML templates aren't scanned, though they are used.
- **"Unknown" covers real use.** Packages that Django loads by name (django-allauth,
  social-auth-app-django) or that an imported package pulls in (urllib3 via requests) are "unknown",
  not "not imported". That's correct, but it means "not imported" (7 here) is the only bucket
  that's safe to call unused.
- **DefectDojo differs from the offline run by one package.** Live OSV found 25, the offline
  export found 24; the extra one is `django_celery_results 2.0.1`, most likely from an advisory
  published after the export.

## Earlier offline runs (2026-11-27)

Runs from 2026-11-27, all with `--no-llm` (free, so no fix notes). The ranking is the same with or
without Claude; Claude only adds the notes.

| Repo | Why it's a good test | Commit |
|---|---|---|
| [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) (Python) | OWASP's deliberately vulnerable Django app: old pins, 25 requirements files (one per lab) | `2aa4cc1` (2026-11-01) |
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) (Node) | Deliberately vulnerable Express app with 2016-era deps. Juice Shop was already tested | `c5cb68a` (2023-06-21) |
| [DefectDojo/django-DefectDojo](https://github.com/DefectDojo/django-DefectDojo) at tag `2.0.0` (both) | A real production app, not a teaching one: 73 pinned Python deps plus two package.json files | `6e0254c` (2021-06-29) |

**How OSV was queried:** the cloud sandbox these runs came from can't reach `api.osv.dev`. Instead
the tool's OSV calls were answered from OSV's official data export (`osv-vulnerabilities` bucket,
`PyPI/all.zip` and `npm/all.zip`), which has the same records the API serves. A package counted as
affected only when its version was in a record's affected versions or ranges. Spot check: all 73
GitPython advisories listed 3.1.18 explicitly. npm and PyPI registry calls were live. To confirm on
your machine (free, no API key):

```powershell
triage C:\path\to\pygoat --no-llm --json pygoat.json
```

## Summary

| Repo | Deps | Vulnerable | Imported | Unknown | Not imported | Not checked |
|---|---|---|---|---|---|---|
| pygoat | 123 in 25 files | 35 | 13 | 16 | 6 | 0 |
| NodeGoat | 36 | 7 | 6 | 1 | 0 | 2 |
| DefectDojo 2.0.0 | 109 in 3 files | 24 | 13 | 11 | 0 | 6 |

"Not checked" means the spec gives no version to look up (`*`, git URLs, `file:`).

### pygoat: top 5 of 35

| # | Package | Version | Severity | Usage | Score | Fix |
|---|---|---|---|---|---|---|
| 1 | django (lab) | 3.2.18 | 9.8 | imported (9 files) | 9.8 | 5.2.17 (major) |
| 2 | Django (main app) | 4.2 | 9.8 | imported (65 files) | 9.8 | 5.2.17 (major) |
| 3 | pillow (lab) | 8.0.0 | 9.8 | imported, `Image.open(file)` on an upload | 9.8 | 13.0.0 (major) |
| 4 | pyyaml (lab) | 5.1 | 9.8 | imported, `yaml.load(file.stream, Loader=yaml.Loader)` | 9.8 | 5.4 |
| 5 | PyJWT (lab) | 2.8.0 | 9.1 | imported, `jwt.decode(...)` | 9.1 | 2.15.0 |

The 6 at the bottom are real "not imported" calls, all in the root `requirements.txt`. I checked
each by grep: Pillow 12.1.0, PyJWT 2.4.0, cryptography, oauthlib and zipp are never imported by the
main app. python-dotenv is never imported by its lab.

### NodeGoat: all 7

| # | Package | Version | Severity | Usage | Score | Fix |
|---|---|---|---|---|---|---|
| 1 | mongodb | 2.1.18~ | 8.0 | imported (2 files) | 8.0 | 3.1.13 (major) |
| 2 | body-parser | 1.15.1~ | 7.5 | imported, `bodyParser.json()` | 7.5 | 1.20.9 |
| 3 | marked | 0.3.5 | 7.5 | imported (1 file) | 7.5 | 4.0.10 (major) |
| 4 | swig | 1.4.2~ | 7.5 | imported (template engine) | 7.5 | no fixed version |
| 5 | express | 4.13.4~ | 6.1 | imported (2 files) | 6.1 | 4.20.0 |
| 6 | underscore | 1.8.3~ | 9.8 | imported but never used | 5.88 | 1.13.8 |
| 7 | grunt (dev) | 1.0.3~ | 7.1 | unknown: in package.json scripts, dev tooling | 2.13 | 1.5.3 |

### DefectDojo 2.0.0: top 5 of 24

| # | Package | Version | Severity | Usage | Score | Fix |
|---|---|---|---|---|---|---|
| 1 | Django | 3.1.12 | 9.8 | imported (265 files) | 9.8 | 5.2.17 (major) |
| 2 | GitPython | 3.1.18 | 9.8 | imported as `git` | 9.8 | 3.2.1 |
| 3 | python-jose | 3.3.0 | 9.1 | imported, `jwt.decode(id_token, ...)` in `dojo/okta.py` | 9.1 | 3.4.0 |
| 4 | asteval | 0.9.25 | 8.4 | imported, `Interpreter()` in `dojo/utils.py` | 8.4 | 1.0.9 (major) |
| 5 | lxml | 4.6.3 | 8.2 | imported (3 parsers) | 8.2 | 6.1.0 (major) |

The frontend libraries (moment, jszip, bootstrap, datatables.net) show as "unknown". They're loaded
by `<script>` tags in Django templates, which the scanner doesn't read.

## False positives found and fixed in this PR

Each one came from these runs. Each fix has a test.

| What went wrong | Example | Fix |
|---|---|---|
| A function the advisory names counted even when it was called on another library's object | Pillow got "calls it" from `yaml.load(...)` in the same file | Python calls only count on names the package bound, or on variables assigned from them (`img = Image.open(f)`) |
| Advisory text parsing missed lists and grabbed prose | "the load and load_all functions because..." found `load_all` and `because`, not `load`, so PyYAML's `yaml.load` didn't match | Handles "X and Y functions". The word after "function" only counts if it looks like code |
| One repo-wide scan for every manifest | pygoat's 6 Flask versions (one per lab) all showed "23 files" | Each manifest's usage is scanned in its own folder, minus subfolders with their own manifest. `requirements/base.txt` covers its parent folder |
| Packages loaded by name looked unused | `crispy_forms`, `allauth`, `whitenoise` in Django settings; `grunt.loadNpmTasks("grunt-contrib-watch")` | A package named in a string in source code is "unknown", with the file:line |
| Transitive deps pinned in requirements looked unused | urllib3, certifi, idna, Werkzeug, Jinja2, sqlparse were "not imported" (weight 0.2), but requests, Flask and Django run them | "unknown: required by requests, which your code imports", using the registry's dependency list (up to 3 levels) |
| Import name differs from the package name | GitPython is `import git`, social-auth-core is `social_core`. GitPython (CVSS 9.8) ranked near the bottom | More mappings, plus guesses that drop `django-`/`python-`/`-binary` |
| Dev tools ranked like production code | black (pre-commit only) scored 5.88, medium | Named only by CI, pre-commit, linter or test configs means dev tooling, so the 0.5 dev factor applies |
| An unused import ranked as used | NodeGoat's `const _ = require("underscore")` is never used, but ranked #1 critical | Imported but never used weighs 0.6, like unknown |
| Test folder missed | `dojo/unittests/` counted as app code | `unittests/`, `unit_tests/`, `integration_tests/` are test folders |

## Known false positives and limits still there

- **Ranges are checked at their lowest version when there's no lockfile.** pygoat's
  `requests>=2.26.0` is checked at the floor ("range floor" in the table). *Since fixed for
  `package-lock.json`, `poetry.lock` and pinned requirements; `yarn.lock` isn't read yet.*
- **No transitive npm vulnerabilities.** *Since fixed: packages a `package-lock.json` installs are
  checked and marked "via <direct dep>".*
- **"Calls it?" is noisy for big frameworks.** Django has 21 to 96 advisories per version here,
  and together they name dozens of functions, so `HttpResponse()` or `forms.CharField(...)` counts as a call. It only breaks ties, so it doesn't
  move the score, but it shouldn't be read as proof on packages with that many advisories.
- **Templates and HTML aren't scanned**, so browser libraries in DefectDojo's `components/` are
  "unknown", not "imported".
- **"Required by" uses the parent's latest release**, not the pinned one, to list its
  dependencies. That's close enough for "is this pulled in at all", but not exact.
- **One row per package version.** pygoat has 6 Werkzeug rows because 6 labs pin 6 versions.
  Identical package+version rows across manifests are now merged into one row.

## Next run worth doing

One keyed run on DefectDojo to check the fix notes (`triage <path> --top 5`, needs
`ANTHROPIC_API_KEY`). Only 5 short notes are requested, so it should cost a few cents with Opus
and less with `--model haiku`.
