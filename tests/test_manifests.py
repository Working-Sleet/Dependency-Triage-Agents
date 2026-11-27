from triage_agent import manifests

from conftest import NODE_REPO, PY_REPO, SAMPLE


def by_name(root):
    return {d.name: d for d in manifests.scan(root)}


def test_requirements_pinned_and_ranged():
    deps = by_name(PY_REPO)
    assert (deps["requests"].version, deps["requests"].version_source) == ("2.25.0", "pinned")
    assert (deps["PyYAML"].version, deps["PyYAML"].version_source) == ("5.3", "range_min")  # >=5.3,<6
    assert deps["beautifulsoup4"].version == "4.9.0"  # ~=4.9.0
    assert deps["urllib3"].version == "1.26.4"  # extras and an environment marker
    assert deps["certifi"].version == "2020.12.5"  # --hash option dropped
    assert deps["flask"].version is None and deps["flask"].version_source is None  # no version at all
    assert "private" not in " ".join(deps)  # git URLs and -r lines are skipped
    assert deps["pytest"].dev and deps["pytest"].manifest == "requirements-dev.txt"
    assert not deps["requests"].dev


def test_python_version_specs(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "a==1.2.*\nb>1.0\nc<3\nd>=1.0,>=1.4,!=1.5\ne===2.0\nf ~= 0.9\n")
    deps = by_name(tmp_path)
    assert deps["a"].version == "1.2" and deps["a"].version_source == "range_min"
    assert deps["b"].version is None  # exclusive bound: no version we can name
    assert deps["c"].version is None
    assert deps["d"].version == "1.4"
    assert deps["e"].version_source == "pinned"
    assert deps["f"].version == "0.9"


def test_package_json_dependencies_and_dev():
    deps = by_name(NODE_REPO)
    assert not deps["lodash"].dev and deps["minimist"].dev and deps["@types/node"].dev
    assert (deps["left-pad"].version, deps["left-pad"].version_source) == ("1.3.0", "pinned")
    assert (deps["lodash"].version, deps["lodash"].version_source) == ("4.17.15", "range_min")
    assert deps["axios"].version == "0.21.0"  # ">=0.21.0 <1.0.0"
    assert deps["local-lib"].version is None and deps["moment"].version is None


def test_npm_range_forms():
    v = manifests.npm_version
    assert v("^1.2.3") == ("1.2.3", "range_min")
    assert v("1.2.3") == ("1.2.3", "pinned") and v("v1.2.3") == ("1.2.3", "pinned") and v("= 1.2.3")[1] == "pinned"
    assert v("~1.2")[0] == "1.2.0" and v("1.2.x")[0] == "1.2.0" and v("1")[0] == "1.0.0"
    assert v(">=1 <2")[0] == "1.0.0" and v("1.0.0 - 2.0.0")[0] == "1.0.0"
    assert v("^2.0.0 || ^1.5.0")[0] == "1.5.0"  # lowest allowed across alternatives
    assert v("1.2.3-rc.1") == ("1.2.3-rc.1", "pinned")
    for spec in ("<2", "*", "latest", "github:user/repo", "user/repo", "file:../x", "npm:foo@1.0.0", ""):
        assert v(spec) == (None, None), spec


def test_sample_repo_still_parses():
    deps = by_name(SAMPLE)
    assert set(deps) == {"lodash", "express", "react", "minimist", "requests", "Jinja2", "flask"}
    assert deps["flask"].version == "2.0" and deps["flask"].version_source == "range_min"


def test_broken_package_json_is_skipped(tmp_path):
    (tmp_path / "package.json").write_text("{not json")
    assert manifests.scan(tmp_path) == []
