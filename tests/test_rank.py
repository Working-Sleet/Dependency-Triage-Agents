from conftest import NODE_REPO

from triage_agent import rank
from triage_agent.models import Advisory, Dependency, Finding
from triage_agent.reachability import find_usage


def finding(name, usage_status, cvss=None, label="HIGH", dev=False, reason="", fixed=("9.9.9",), version="1.0.0",
            manifest="package.json", usages=()):
    f = Finding(Dependency(name, "npm", version, version, manifest, dev),
                advisories=[Advisory(f"GHSA-{name}", "x", label, fixed_versions=list(fixed), cvss=cvss)])
    f.usage = {"status": usage_status, "reason": reason, "usages": list(usages), "files": []}
    return f


def test_usage_outranks_raw_severity():
    rows = rank.rank([
        finding("unused-critical", "not_imported", cvss=9.8),  # 9.8 x 0.2 = 1.96
        finding("used-medium", "imported", cvss=6.1, reason="2 files"),  # 6.1
        finding("maybe-high", "unknown", cvss=7.5),  # 4.5
        finding("tests-only", "imported", cvss=9.8, reason="only in tests"),  # 3.92
    ])
    assert [r.package for r in rows] == ["used-medium", "maybe-high", "tests-only", "unused-critical"]
    f = finding("never-used", "imported", cvss=9.8, reason="imported in 1 file but never used")
    f.usage["unused"] = True
    assert rank.rank([f])[0].score == 5.88
    assert [r.rank for r in rows] == [1, 2, 3, 4]
    assert rows[0].score == 6.1 and rows[0].risk == "medium"
    assert rows[2].usage == "imported" and rows[2].usage_detail == "only in tests"


def test_dev_dependencies_rank_lower():
    rows = rank.rank([finding("dev", "imported", cvss=9.8, dev=True), finding("prod", "imported", cvss=7.0)])
    assert [r.package for r in rows] == ["prod", "dev"] and rows[1].score == 4.9


def test_label_stands_in_when_there_is_no_cvss_vector():
    rows = rank.rank([finding("a", "imported", label="CRITICAL"), finding("b", "imported", label="UNKNOWN")])
    assert (rows[0].severity, rows[0].severity_source) == (9.5, "label")
    assert (rows[1].severity, rows[1].severity_source) == (5.0, "unknown")


def test_highest_cvss_wins_and_lowest_fix_covers_all_advisories():
    f = Finding(Dependency("express", "npm", "4.17.1", "~4.17.1", "package.json"), advisories=[
        Advisory("A", "open redirect", "MODERATE", fixed_versions=["4.19.2", "5.0.0-beta.3"], cvss=6.1),
        Advisory("B", "xss", "LOW", fixed_versions=["4.20.0", "5.0.0"], cvss=3.1)])
    f.usage = {"status": "imported", "reason": "1 file", "usages": []}
    (row,) = rank.rank([f])
    assert row.severity == 6.1 and row.fixed_version == "4.20.0"  # stays on the 4.x line


def test_tie_break_prefers_calls_to_the_advisory_function():
    call = {"file": "src/a.js", "line": 3, "code": "res.redirect(x)", "kind": "advisory_call"}
    test_call = {"file": "test/a.test.js", "line": 3, "code": "res.redirect(x)", "kind": "advisory_call"}
    rows = rank.rank([finding("aaa", "imported", cvss=7.0, usages=[test_call]),
                      finding("zzz", "imported", cvss=7.0, usages=[call])])
    assert [r.package for r in rows] == ["zzz", "aaa"]  # test-file calls don't count
    assert rows[0].calls_advisory_function and rows[0].evidence[0] == "src/a.js:3: res.redirect(x)"


def test_same_package_in_two_manifests_is_one_row():
    rows = rank.rank([finding("lodash", "imported", cvss=7.2, manifest="package.json"),
                      finding("lodash", "imported", cvss=7.2, manifest="frontend/package.json", dev=True)])
    assert len(rows) == 1 and rows[0].manifests == ["frontend/package.json", "package.json"]
    assert not rows[0].dev  # a prod dependency somewhere means it ships


def test_packages_without_advisories_are_not_ranked():
    f = Finding(Dependency("react", "npm", "18.0.0", "^18.0.0", "package.json"), latest="18.3.0")
    assert rank.rank([f]) == []


def test_ranking_with_real_scan_of_fixture():
    text = "Command Injection via the template function. `_.template`"
    f = finding("lodash", "imported", cvss=7.2)
    f.usage = find_usage(NODE_REPO, f.dependency, text).to_dict()
    (row,) = rank.rank([f])
    assert row.calls_advisory_function and "_.template(" in row.evidence[0]
    assert row.evidence[0].startswith("src/server.js:7")
