import json
import shutil

from conftest import FIXTURES

from triage_agent import lockfiles, manifests, rank, reachability, report
from triage_agent.models import Advisory, Finding


def by_key(deps):
    return {(d.name, d.version): d for d in deps}


def test_v3_exact_versions_for_direct_deps():
    deps = {d.name: d for d in manifests.scan(FIXTURES / "lock_v3") if not d.transitive}
    assert (deps["lodash"].version, deps["lodash"].version_source) == ("4.17.21", "lockfile")  # not the 4.17.15 floor
    assert deps["express"].version == "4.17.1" and deps["mocha"].dev


def test_v3_transitive_packages_and_their_chain():
    trans = by_key(d for d in manifests.scan(FIXTURES / "lock_v3") if d.transitive)
    assert trans[("body-parser", "1.19.0")].via == ["express"]
    assert trans[("qs", "6.9.0")].via == ["express"]  # hoisted, required by express
    assert trans[("qs", "6.7.0")].via == ["express", "body-parser"]  # nested under body-parser
    assert trans[("debug", "4.1.0")].via == ["mocha"] and trans[("debug", "4.1.0")].dev
    assert trans[("qs", "6.7.0")].manifest == "package-lock.json"
    assert ("orphan", "1.0.0") not in trans  # nothing requires it
    assert all(d.version_source == "lockfile" for d in trans.values())


def test_optional_package_under_a_dev_dependency_is_dev():
    # the lockfile marks fsevents "optional" but not "dev"; only mocha (a devDependency) installs it
    trans = {(d.name, d.version): d for d in manifests.scan(FIXTURES / "lock_v3") if d.transitive}
    assert trans[("fsevents", "2.1.0")].dev and trans[("fsevents", "2.1.0")].via == ["mocha"]
    assert not trans[("qs", "6.9.0")].dev


def test_v2_lockfile_is_read():
    deps = manifests.scan(FIXTURES / "lock_v2")
    (m,) = [d for d in deps if d.name == "minimist"]
    assert (m.version, m.version_source, m.transitive) == ("1.2.5", "lockfile", False)


def test_v1_lockfile_and_no_lockfile_fall_back_to_range_floor(tmp_path):
    (d,) = manifests.scan(FIXTURES / "lock_v1")
    assert (d.version, d.version_source) == ("1.2.0", "range_min")
    shutil.copy(FIXTURES / "lock_v3" / "package.json", tmp_path / "package.json")
    deps = manifests.scan(tmp_path)
    assert {d.version_source for d in deps} == {"range_min"} and not any(d.transitive for d in deps)
    assert lockfiles.read_package_lock(FIXTURES / "lock_v1" / "package-lock.json") is None


def test_scan_can_skip_lockfiles():
    deps = manifests.scan(FIXTURES / "lock_v3", lockfiles=False)
    assert {d.version_source for d in deps} == {"range_min"} and len(deps) == 3


def _vuln(dep, cvss=9.8):
    return Finding(dep, advisories=[Advisory(f"GHSA-{dep.name}", "x", "CRITICAL", fixed_versions=["99.0.0"], cvss=cvss)])


def test_transitive_usage_borrows_the_parent_and_is_weighted_down():
    root = FIXTURES / "lock_v3"
    deps = manifests.scan(root)
    qs = next(d for d in deps if (d.name, d.version) == ("qs", "6.7.0"))
    lodash = next(d for d in deps if d.name == "lodash")
    findings = [_vuln(qs), _vuln(lodash)]
    for f in findings:
        f.usage = reachability.find_usage(root, f.dependency).to_dict()
        if f.dependency.transitive:
            f.usage = reachability.transitive_usage(root, f.dependency, f.usage)
    assert findings[0].usage["transitive"] and findings[0].usage["status"] == "imported"
    assert "via express > body-parser > qs" in findings[0].usage["reason"]
    rows = {r.package: r for r in rank.rank(findings)}
    assert rows["lodash"].score == 9.8 and rows["lodash"].dependency == "direct"
    assert rows["qs"].score == 4.9 and rows["qs"].dependency == "transitive"
    assert rows["qs"].via == ["express", "body-parser"]
    assert rows["qs"].evidence and rows["qs"].evidence[0].startswith("src/app.js")  # the parent's lines


def test_transitive_package_imported_directly_counts_fully(tmp_path):
    shutil.copytree(FIXTURES / "lock_v3", tmp_path / "r")
    (tmp_path / "r" / "src" / "parse.js").write_text('const qs = require("qs");\nqs.parse(x);\n')
    root = tmp_path / "r"
    qs = next(d for d in manifests.scan(root) if (d.name, d.version) == ("qs", "6.9.0"))
    f = _vuln(qs)
    f.usage = reachability.transitive_usage(root, qs, reachability.find_usage(root, qs).to_dict())
    assert not f.usage.get("transitive") and "imported directly" in f.usage["reason"]
    assert rank.rank([f])[0].score == 9.8
    # the copy nested under body-parser isn't what require("qs") loads, so it borrows body-parser's usage
    nested = next(d for d in manifests.scan(root) if (d.name, d.version) == ("qs", "6.7.0"))
    assert qs.hoisted and not nested.hoisted
    g = _vuln(nested)
    g.usage = reachability.transitive_usage(root, nested, reachability.find_usage(root, nested).to_dict())
    assert g.usage["transitive"] and rank.rank([g])[0].score == 4.9


def test_transitive_package_imported_only_by_tests_keeps_the_test_weight(tmp_path):
    shutil.copytree(FIXTURES / "lock_v3", tmp_path / "r")
    (tmp_path / "r" / "test").mkdir()
    (tmp_path / "r" / "test" / "parse.test.js").write_text('const qs = require("qs");\nqs.parse(x);\n')
    root = tmp_path / "r"
    qs = next(d for d in manifests.scan(root) if (d.name, d.version) == ("qs", "6.9.0"))
    f = _vuln(qs)
    f.usage = reachability.transitive_usage(root, qs, reachability.find_usage(root, qs).to_dict())
    assert rank.rank([f])[0].score == round(9.8 * 0.4, 2)


def test_same_package_and_version_is_one_row_listing_every_manifest(tmp_path):
    shutil.copytree(FIXTURES / "lock_v3", tmp_path / "r")
    (tmp_path / "r" / "tools").mkdir()
    (tmp_path / "r" / "tools" / "package.json").write_text(json.dumps({"dependencies": {"qs": "6.9.0"}}))
    root = tmp_path / "r"
    qs = [d for d in manifests.scan(root) if (d.name, d.version) == ("qs", "6.9.0")]
    assert {d.manifest for d in qs} == {"package-lock.json", "tools/package.json"}
    findings = [_vuln(d) for d in qs]
    for f in findings:
        f.usage = {"status": "not_imported", "reason": "no import found", "usages": [], "files": []}
    (row,) = rank.rank(findings)
    assert row.manifests == ["package-lock.json", "tools/package.json"]
    assert row.dependency == "direct"  # direct somewhere wins


def test_python_poetry_lock_and_fully_pinned_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests>=2.0\nflask>=2.0\nPyYAML\n")
    (tmp_path / "requirements-lock.txt").write_text("flask==2.0.3\nPyYAML==5.4\n")
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.25.1"\n\n[[package]]\nname = "pyyaml"\nversion = "5.3"\n')
    deps = {(d.name, d.manifest): d for d in manifests.scan(tmp_path)}
    r = deps[("requests", "requirements.txt")]
    assert (r.version, r.version_source, r.locked_by) == ("2.25.1", "lockfile", "poetry.lock")
    assert deps[("flask", "requirements.txt")].version == "2.0.3"  # from the fully pinned file
    assert deps[("flask", "requirements.txt")].locked_by == "requirements-lock.txt"
    assert deps[("PyYAML", "requirements.txt")].version == "5.3"  # poetry.lock beats the pinned file


def test_poetry_project_without_requirements(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.poetry]\nname = "x"\n\n[tool.poetry.dependencies]\npython = "^3.10"\nDjango = "^3.2"\n\n'
        '[tool.poetry.group.dev.dependencies]\npytest = "^7"\n')
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "django"\nversion = "3.2.18"\n\n[[package]]\nname = "pytest"\nversion = "7.1.0"\n')
    deps = {d.name: d for d in manifests.scan(tmp_path)}
    assert set(deps) == {"Django", "pytest"}
    assert (deps["Django"].version, deps["Django"].version_source) == ("3.2.18", "lockfile")
    assert deps["pytest"].dev and not deps["Django"].dev


def test_report_labels_range_floor_and_transitive():
    from triage_agent.models import Ranked
    common = dict(manifests=["package.json"], dev=False, severity=9.8, severity_source="cvss", usage="imported",
                  usage_detail="1 file", score=4.9, risk="medium", fixed_version="6.7.3", advisories=[{"id": "X"}])
    rows = [Ranked(1, "qs", "npm", "6.7.0", "lockfile", dependency="transitive", via=["express", "body-parser"],
                   **common),
            Ranked(2, "lodash", "npm", "4.17.15", "range_min", **common)]
    meta = {"root": "r", "dependencies": 2, "manifests": 1, "checked": 2}
    text = report.to_text(rows, meta, [])
    assert "via express" in text and "range floor" in text and "lockfile" in text
    assert "2 vulnerable packages (1 direct, 1 transitive)" in text
