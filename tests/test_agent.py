import json
from pathlib import Path
from types import SimpleNamespace

import httpx

from triage_agent import cli, manifests, reachability, report, sources, triage
from triage_agent.models import Advisory, Dependency, Finding

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-repo"

OSV_LODASH = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "summary": "Command Injection in lodash",
    "details": "lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
    "aliases": ["CVE-2021-23337"],
    "database_specific": {"severity": "HIGH"},
    "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
    "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}],
}


def fake_transport():
    latest = {"lodash": "4.17.21", "express": "5.1.0", "react": "18.2.0", "minimist": "1.2.8",
              "requests": "2.32.3", "Jinja2": "3.1.4", "flask": "3.0.0"}

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.startswith("https://registry.npmjs.org/"):
            return httpx.Response(200, json={"version": latest[url.split("/")[3]]})
        if url.startswith("https://pypi.org/pypi/"):
            return httpx.Response(200, json={"info": {"version": latest[url.split("/")[4]]}})
        if url == sources.OSV_BATCH:
            qs = json.loads(req.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": OSV_LODASH["id"]}]} if q["package"]["name"] == "lodash" else {} for q in qs]})
        if url == sources.OSV_VULN.format(id=OSV_LODASH["id"]):
            return httpx.Response(200, json=OSV_LODASH)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_scan_sample_repo():
    deps = {d.name: d for d in manifests.scan(SAMPLE)}
    assert set(deps) == {"lodash", "express", "react", "minimist", "requests", "Jinja2", "flask"}
    assert deps["lodash"].version == "4.17.15"
    assert deps["express"].version == "4.17.1"
    assert deps["minimist"].dev is True
    assert deps["requests"].version == "2.25.0"
    assert deps["flask"].version is None  # unpinned


def test_npm_spec_parsing():
    assert manifests.npm_version_from_spec("^1.2.3") == "1.2.3"
    assert manifests.npm_version_from_spec(">=1 <2") is None
    assert manifests.npm_version_from_spec("github:user/repo") is None


def test_gather_and_heuristic_triage():
    deps = manifests.scan(SAMPLE)
    with httpx.Client(transport=fake_transport()) as client:
        findings = [f for f in sources.gather(deps, client) if f.needs_triage]
    names = {f.dependency.name for f in findings}
    assert "react" not in names  # current, no advisories
    lodash = next(f for f in findings if f.dependency.name == "lodash")
    assert lodash.advisories[0].fixed_versions == ["4.17.21"]

    _, decisions = triage.heuristic_triage(findings)
    assert decisions[0].package == "lodash"
    assert (decisions[0].risk, decisions[0].action, decisions[0].target_version) == ("high", "upgrade_now", "4.17.21")
    express = next(d for d in decisions if d.package == "express")
    assert express.action == "schedule" and "Major" in express.rationale


def test_dev_dependency_risk_is_capped():
    f = Finding(Dependency("minimist", "npm", "1.2.5", "1.2.5", "package.json", dev=True), "1.2.8",
                [Advisory("X", "proto pollution", "CRITICAL", fixed_versions=["1.2.6"])])
    d = triage.heuristic_decision(f)
    assert d.risk == "medium" and d.target_version == "1.2.6"


class FakeClient:
    def __init__(self, payload, stop_reason="end_turn"):
        self.calls = []
        msg = SimpleNamespace(stop_reason=stop_reason,
                              content=[SimpleNamespace(type="text", text=json.dumps(payload))])
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: self.calls.append(kw) or msg))


def test_claude_triage_request_and_parse():
    payload = {"summary": "One urgent fix.", "decisions": [
        {"package": "express", "ecosystem": "npm", "current_version": "4.17.1", "risk": "low",
         "action": "schedule", "target_version": "5.1.0", "rationale": "Major bump."},
        {"package": "lodash", "ecosystem": "npm", "current_version": "4.17.15", "risk": "high",
         "action": "upgrade_now", "target_version": "4.17.21", "rationale": "CVE-2021-23337."}]}
    client = FakeClient(payload)
    f = Finding(Dependency("lodash", "npm", "4.17.15", "^4.17.15", "package.json"), "4.17.21")
    f.usage = {"package": "lodash", "imported": True, "files": ["src/server.js"],
               "usages": [{"file": "src/server.js", "line": 9, "code": "_.template(x)", "kind": "use"}],
               "truncated": False}
    summary, decisions = triage.claude_triage([f], client=client)
    assert "_.template(x)" in client.calls[0]["messages"][0]["content"]
    assert decisions[1].reachability == "unknown"  # default when the model omits it
    assert summary == "One urgent fix." and decisions[0].package == "lodash"
    kw = client.calls[0]
    assert kw["model"] == "claude-opus-5-5"
    assert kw["fallbacks"] == "default"
    assert kw["output_config"]["format"]["type"] == "json_schema"


def test_claude_refusal_raises():
    client = FakeClient({}, stop_reason="refusal")
    f = Finding(Dependency("x", "npm", "1.0.0", "1.0.0", "package.json"), "2.0.0")
    try:
        triage.claude_triage([f], client=client)
    except triage.TriageError:
        return
    raise AssertionError("expected TriageError")


def test_cli_fail_on(monkeypatch, capsys):
    real_gather = sources.gather
    monkeypatch.setattr(sources, "gather",
                        lambda deps: real_gather(deps, httpx.Client(transport=fake_transport())))
    code = cli.main([str(SAMPLE), "--no-llm", "--fail-on", "high"])
    out = capsys.readouterr().out
    assert code == 1
    assert "| 🟠 high | lodash (npm)" in out


def test_target_version_stays_on_current_release_line():
    dep = Dependency("express", "npm", "4.17.1", "~4.17.1", "package.json")
    f = Finding(dep, "5.1.0", [
        Advisory("A", "open redirect", "MODERATE", fixed_versions=["4.19.2", "5.0.0-beta.3"]),
        Advisory("B", "xss", "LOW", fixed_versions=["4.20.0", "5.0.0"]),
    ])
    assert triage.heuristic_decision(f).target_version == "4.20.0"


def test_find_usage_js_import_and_calls():
    dep = Dependency("lodash", "npm", "4.17.15", "^4.17.15", "package.json")
    r = reachability.find_usage(SAMPLE, dep)
    assert r.imported and r.files == ["src/server.js"]
    codes = [u.code for u in r.usages]
    assert any("_.template(" in c for c in codes)
    assert {u.kind for u in r.usages} == {"import", "use"}


def test_find_usage_python_and_not_used():
    req = reachability.find_usage(SAMPLE, Dependency("requests", "PyPI", "2.25.0", "", "requirements.txt"))
    assert req.imported and any("requests.get(" in u.code for u in req.usages)
    jinja = reachability.find_usage(SAMPLE, Dependency("Jinja2", "PyPI", "2.11.2", "", "requirements.txt"))
    assert not jinja.imported and jinja.usages == []


def test_js_import_forms(tmp_path):
    (tmp_path / "a.ts").write_text(
        'import { template as tpl, get } from "lodash";\n'
        'import merge from "lodash/merge";\n'
        'const x = tpl(input);\n'
        'merge(a, b);\n'
        'const lodashy = "lodash is great";\n'
    )
    r = reachability.find_usage(tmp_path, Dependency("lodash", "npm", "4.0.0", "", "package.json"))
    lines = {(u.line, u.kind) for u in r.usages}
    assert lines == {(1, "import"), (2, "import"), (3, "use"), (4, "use")}


def test_python_import_name_mapping(tmp_path):
    (tmp_path / "m.py").write_text("import yaml\nyaml.load(data)\n")
    r = reachability.find_usage(tmp_path, Dependency("PyYAML", "PyPI", "5.3", "", "requirements.txt"))
    assert r.imported and [u.kind for u in r.usages] == ["import", "use"]


def test_heuristic_uses_reachability():
    dep = Dependency("Jinja2", "PyPI", "2.11.2", "", "requirements.txt")
    f = Finding(dep, "3.1.6", [Advisory("X", "xss", "HIGH", fixed_versions=["3.1.6"])])
    f.usage = reachability.find_usage(SAMPLE, dep).to_dict()
    d = triage.heuristic_decision(f)
    assert (d.reachability, d.risk) == ("not_used", "low")

    dep = Dependency("lodash", "npm", "4.17.15", "^4.17.15", "package.json")
    f = Finding(dep, "4.17.21", [Advisory("Y", "cmd injection", "HIGH", fixed_versions=["4.17.21"])])
    f.usage = reachability.find_usage(SAMPLE, dep).to_dict()
    d = triage.heuristic_decision(f)
    assert (d.risk, d.reachability) == ("high", "unknown") and d.evidence[0].startswith("src/server.js:3")

    f.advisories[0].details = "Command injection via the template function."
    d = triage.heuristic_decision(f)
    assert d.reachability == "likely_reachable" and "_.template(" in d.evidence[0]


def test_markdown_report_shows_evidence():
    d = triage.Decision("lodash", "npm", "4.17.15", "high", "upgrade_now", "4.17.21", "a|b",
                        "reachable", ["src/server.js:9: _.template(req.query.template)"])
    md = report.to_markdown("s", [d], {"root": ".", "dependencies": 1, "manifests": 1, "triager": "x"})
    assert "✅ reachable" in md and "## Evidence" in md and "a\\|b" in md


EXPRESS_ADVISORY = ("Versions of Express.js prior to 4.19.2 are vulnerable to an open redirect when "
                    "user-provided URLs are passed to res.location() and res.redirect().")


def test_advisory_function_names():
    assert triage_names(EXPRESS_ADVISORY) == {"location", "redirect"}
    assert "template" in triage_names("Command injection via `_.template` in lodash")
    assert triage_names("the affected function() was used") == set()


def triage_names(text):
    return reachability.advisory_function_names(text)


def test_advisory_call_catches_handler_objects():
    dep = Dependency("express", "npm", "4.17.1", "~4.17.1", "package.json")
    r = reachability.find_usage(SAMPLE, dep, EXPRESS_ADVISORY)
    calls = [u for u in r.usages if u.kind == "advisory_call"]
    assert [(u.file, u.code) for u in calls] == [("src/server.js", 'res.redirect(req.query.next || "/");')]

    f = Finding(dep, "5.1.0", [Advisory("A", "open redirect", "MODERATE", fixed_versions=["4.19.2"],
                                        details=EXPRESS_ADVISORY)])
    f.usage = r.to_dict()
    d = triage.heuristic_decision(f)
    assert d.reachability == "likely_reachable" and "res.redirect(" in d.evidence[0]


def test_advisory_call_needs_an_import(tmp_path):
    (tmp_path / "x.js").write_text("res.redirect(url);\n")
    r = reachability.find_usage(tmp_path, Dependency("express", "npm", "4.0.0", "", "package.json"),
                                EXPRESS_ADVISORY)
    assert not r.imported and r.usages == []


def test_no_manifests_says_nothing_was_checked(tmp_path, capsys):
    (tmp_path / "project.godot").write_text("[application]\n")
    out = tmp_path / "report.md"
    assert cli.main([str(tmp_path), "--no-llm", "-o", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "nothing was checked" in text
    assert "All dependencies are current" not in text and "Nothing needs attention" not in text
    assert "no package.json or requirements" in capsys.readouterr().err
