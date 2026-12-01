import json

import pytest
from conftest import CRIT, HIGH, MED, NODE_REPO, PY_REPO, FakeClaude, FakeOSV

from triage_agent import cli, cvss, notes, sources
from triage_agent.cache import Cache
from triage_agent.manifests import scan


def test_cvss_base_scores():
    assert cvss.base_score(CRIT) == 9.8
    assert cvss.base_score(HIGH) == 7.2
    assert cvss.base_score(MED) == 6.1
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss.base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert cvss.base_score("garbage") is None


def test_osv_lookup_parses_cvss_and_fixes():
    fake = FakeOSV()
    findings = sources.gather(scan(NODE_REPO), fake.client())
    lodash = next(f for f in findings if f.dependency.name == "lodash")
    (adv,) = lodash.advisories
    assert adv.cvss == 7.2 and adv.severity == "HIGH" and adv.fixed_versions == ["4.17.21"]
    mocha = next(f for f in findings if f.dependency.name == "mocha")
    assert mocha.advisories[0].cvss is None and mocha.advisories[0].severity == "HIGH"
    queried = [u for u in fake.requests if u == sources.OSV_BATCH]
    assert len(queried) == 1  # one batch for all versioned deps


def test_cache_means_a_rerun_makes_no_requests(tmp_path):
    cache = Cache(tmp_path / ".cache")
    first = FakeOSV()
    sources.gather(scan(NODE_REPO), first.client(), cache=cache)
    assert any("osv.dev" in u for u in first.requests)
    assert (tmp_path / ".cache" / "osv-vuln").is_dir()
    second = FakeOSV()
    again = sources.gather(scan(NODE_REPO), second.client(), cache=cache)
    assert second.requests == []
    assert next(f for f in again if f.dependency.name == "lodash").advisories[0].cvss == 7.2


def test_expired_cache_is_refetched(tmp_path):
    cache = Cache(tmp_path, ttl=-1)
    sources.gather(scan(NODE_REPO), FakeOSV().client(), cache=cache)
    fake = FakeOSV()
    sources.gather(scan(NODE_REPO), fake.client(), cache=cache)
    assert fake.requests


def test_cli_no_llm_table_and_json(fake_osv, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "out.json"
    assert cli.main([str(NODE_REPO), "--no-llm", "--json", str(out)]) == 0
    text = capsys.readouterr().out
    assert "lodash" in text and "Score" in text and "Fix:" not in text
    data = json.loads(out.read_text())
    order = [f["package"] for f in data["findings"]]
    # lodash 7.2 x 1.0; express 6.1 x 1.0; mocha 8.0 (label) x 0.6 unknown x 0.5 dev = 2.4;
    # left-pad 9.8 x 0.2 not imported = 1.96; minimist 9.8 x 0.4 tests only x 0.5 dev = 1.96 (tie: by name)
    assert order == ["lodash", "express", "mocha", "left-pad", "minimist"]
    assert [f["score"] for f in data["findings"]] == [7.2, 6.1, 2.4, 1.96, 1.96]
    assert data["findings"][0]["fixed_version"] == "4.17.21" and data["findings"][0]["fix_note"] is None
    assert data["meta"]["unchecked"] == 2 and {u["package"] for u in data["unchecked"]} == {"local-lib", "moment"}
    assert any(u["package"] == "axios" for u in data["other_updates"])
    assert (tmp_path / ".cache").is_dir()


def test_cli_python_repo(fake_osv, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    cli.main([str(PY_REPO), "--no-llm", "--json", "r.json"])
    data = json.loads((tmp_path / "r.json").read_text())
    rows = {f["package"]: f for f in data["findings"]}
    assert data["findings"][0]["package"] == "PyYAML"  # 9.8, imported, calls load()
    assert rows["PyYAML"]["calls_advisory_function"] and rows["PyYAML"]["version_source"] == "range_min"
    assert rows["Jinja2"]["usage"] == "not_imported"


def test_claude_writes_notes_but_never_changes_the_ranking(fake_osv, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cli.main([str(NODE_REPO), "--no-llm", "--json", "a.json"])
    # The fake model lists packages in a different order and adds one that wasn't asked about.
    fake = FakeClaude({"notes": [{"package": "express", "note": "Upgrade express to 4.19.2."},
                                 {"package": "made-up", "note": "x"},
                                 {"package": "lodash", "note": "Upgrade lodash to 4.17.21; you call _.template."}]})
    real = notes.write_fix_notes
    monkeypatch.setattr(notes, "write_fix_notes", lambda top, **kw: real(top, client=fake, **kw))
    cli.main([str(NODE_REPO), "--top", "2", "--json", "b.json"])
    a, b = (json.loads((tmp_path / n).read_text()) for n in ("a.json", "b.json"))
    strip = lambda d: [{k: v for k, v in f.items() if k != "fix_note"} for f in d["findings"]]  # noqa: E731
    assert strip(a) == strip(b)
    assert [f["fix_note"] for f in b["findings"]][:3] == [
        "Upgrade lodash to 4.17.21; you call _.template.", "Upgrade express to 4.19.2.", None]
    sent = json.loads(fake.calls[0]["messages"][0]["content"].split("\n", 1)[1])
    assert [p["package"] for p in sent] == ["lodash", "express"]  # only the top 2
    assert b["meta"]["fix_notes_by"] == "claude-sonnet-5-5"


def test_notes_request_shape():
    fake = FakeClaude({"notes": []})
    from triage_agent.models import Ranked
    row = Ranked(1, "lodash", "npm", "4.17.15", "range_min", ["package.json"], False, 7.2, "cvss", "imported",
                 "1 file", 7.2, "high", "4.17.21", [{"id": "X", "summary": "s", "severity": "HIGH"}])
    notes.write_fix_notes([row], client=fake)
    kw = fake.calls[0]
    assert kw["model"] == "claude-sonnet-5-5" and kw["fallbacks"] == "default"
    assert kw["output_config"]["format"]["type"] == "json_schema"
    notes.write_fix_notes([row], client=fake, model="haiku")
    assert fake.calls[1]["model"] == "claude-haiku-5-5" and "fallbacks" not in fake.calls[1]
    with pytest.raises(notes.NotesError):
        notes.write_fix_notes([row], client=FakeClaude({}, stop_reason="refusal"))


def test_claude_failure_keeps_the_report(fake_osv, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def boom(top, **kw):
        raise notes.NotesError("Claude's response was cut off (max_tokens)")

    monkeypatch.setattr(notes, "write_fix_notes", boom)
    assert cli.main([str(NODE_REPO), "--json", "r.json"]) == 0
    captured = capsys.readouterr()
    assert "max_tokens" in captured.out and "ranking is unaffected" in captured.out
    assert json.loads((tmp_path / "r.json").read_text())["findings"][0]["package"] == "lodash"


def test_no_llm_never_touches_anthropic(fake_osv, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(notes, "write_fix_notes", lambda *a, **k: pytest.fail("Claude was called"))
    assert cli.main([str(NODE_REPO), "--no-llm"]) == 0


def test_fail_on(fake_osv, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main([str(NODE_REPO), "--no-llm", "--fail-on", "high"]) == 1  # lodash 7.2
    assert cli.main([str(NODE_REPO), "--no-llm", "--fail-on", "critical"]) == 0


def test_failed_osv_lookup_is_not_reported_as_clean(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    fake = FakeOSV(fail_osv=True)
    real = sources.gather
    monkeypatch.setattr(sources, "gather", lambda deps, client=None, **kw: real(deps, fake.client(), **kw))
    cli.main([str(NODE_REPO), "--no-llm", "--no-cache"])
    out = capsys.readouterr().out
    assert "NOT checked" in out and "No known vulnerabilities" not in out


def test_no_manifests_says_nothing_was_checked(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "project.godot").write_text("[application]\n")
    assert cli.main([str(tmp_path), "--no-llm", "--markdown", "r.md"]) == 0
    assert "nothing was checked" in (tmp_path / "r.md").read_text()
    assert "No known vulnerabilities" not in capsys.readouterr().out


def test_markdown_report(fake_osv, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cli.main([str(NODE_REPO), "--no-llm", "--markdown", "r.md"])
    md = (tmp_path / "r.md").read_text()
    assert "| 1 | lodash (npm) | 4.17.15 | range floor | direct |" in md and "### 1. lodash" in md and "_.template(" in md


def test_model_env_var_sets_the_default(monkeypatch):
    monkeypatch.setenv("DEP_TRIAGE_MODEL", "haiku")
    assert cli.build_parser().parse_args([]).model == "haiku"
    monkeypatch.delenv("DEP_TRIAGE_MODEL")
    assert cli.build_parser().parse_args([]).model == "claude-sonnet-5-5"


def test_registry_requires_skips_optional_extras():
    assert sources._py_requires(["urllib3 (<3,>=1.21.1)", "idna<4,>=2.5", "PySocks!=1.5.7; extra == 'socks'",
                                 "colorama; sys_platform == 'win32'"]) == ["urllib3", "idna", "colorama"]
