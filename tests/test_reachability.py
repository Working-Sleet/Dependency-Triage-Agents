from triage_agent.models import Dependency
from triage_agent.reachability import advisory_function_names, find_usage

from conftest import NODE_REPO, PY_REPO, SAMPLE


def py(name):
    return Dependency(name, "PyPI", "1.0", "", "requirements.txt")


def js(name, dev=False):
    return Dependency(name, "npm", "1.0.0", "", "package.json", dev)


def kinds(r):
    return [(u.file, u.line, u.kind) for u in r.usages]


def test_python_ast_import_alias_and_uses():
    r = find_usage(PY_REPO, py("requests"))
    assert r.status == "imported" and r.reason == "1 file"  # tests/ doesn't count as an app file
    assert ("app/main.py", 1, "import") in kinds(r) and ("app/main.py", 6, "use") in kinds(r)  # rq.get(...)


def test_python_name_mismatches():
    yaml = find_usage(PY_REPO, py("PyYAML"), "The load() function runs arbitrary code.")
    assert yaml.status == "imported"
    assert ("app/main.py", 10, "advisory_call") in kinds(yaml)  # `from yaml import load` then load(...)
    bs4 = find_usage(PY_REPO, py("beautifulsoup4"))
    assert bs4.files == ["app/scrape.py"] and ("app/scrape.py", 6, "use") in kinds(bs4)


def test_python_ast_ignores_strings_comments_and_relative_imports(tmp_path):
    (tmp_path / "m.py").write_text('"""import yaml"""\n# import yaml\nfrom . import yaml\nx = "yaml"\n')
    assert find_usage(tmp_path, py("PyYAML")).status == "not_imported"


def test_python_dynamic_and_dotted_imports(tmp_path):
    (tmp_path / "a.py").write_text("import importlib\nmod = importlib.import_module('yaml')\n")
    (tmp_path / "b.py").write_text("from google import protobuf\nimport google.protobuf.json_format as jf\n")
    assert find_usage(tmp_path, py("PyYAML")).files == ["a.py"]
    assert find_usage(tmp_path, py("protobuf")).files == ["b.py"]


def test_unparseable_python_falls_back_to_line_search():
    r = find_usage(PY_REPO, py("urllib3"))
    assert r.status == "imported" and ("app/legacy.py", 4, "use") in kinds(r)


def test_python_not_imported_and_unknown():
    assert find_usage(PY_REPO, py("Jinja2")).status == "not_imported"
    g = find_usage(PY_REPO, py("gunicorn"))
    assert g.status == "unknown" and "Procfile" in g.reason
    t = find_usage(PY_REPO, py("pytest"))
    assert t.status == "imported" and t.reason == "only in tests"


def test_js_require_import_and_advisory_calls():
    text = "Open redirect when URLs are passed to res.location() and res.redirect()."
    r = find_usage(NODE_REPO, js("express"), text)
    assert r.status == "imported" and r.files == ["src/server.js"]
    assert ("src/server.js", 12, "advisory_call") in kinds(r)  # res.redirect on express's res
    axios = find_usage(NODE_REPO, js("axios"))
    assert ("src/client.ts", 1, "import") in kinds(axios) and ("src/client.ts", 4, "use") in kinds(axios)


def test_js_import_forms(tmp_path):
    (tmp_path / "a.ts").write_text(
        'import { template as tpl, get } from "lodash";\n'
        'import merge from "lodash/merge";\n'
        'const x = tpl(input);\n'
        'merge(a, b);\n'
        'const lodashy = "lodash is great";\n'
    )
    r = find_usage(tmp_path, js("lodash"))
    assert {(u.line, u.kind) for u in r.usages} == {(1, "import"), (2, "import"), (3, "use"), (4, "use")}


def test_js_unknown_cases():
    mocha = find_usage(NODE_REPO, js("mocha", dev=True))
    assert mocha.status == "unknown" and "package.json scripts" in mocha.reason
    assert find_usage(NODE_REPO, js("@types/node", dev=True)).status == "unknown"
    assert find_usage(NODE_REPO, js("left-pad")).status == "not_imported"
    minimist = find_usage(NODE_REPO, js("minimist", dev=True))
    assert minimist.status == "imported" and minimist.reason == "only in tests"


def test_no_source_files_means_unknown(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    r = find_usage(tmp_path, py("requests"))
    assert r.status == "unknown" and "no Python source files" in r.reason


def test_advisory_call_needs_an_import(tmp_path):
    (tmp_path / "x.js").write_text("res.redirect(url);\n")
    r = find_usage(tmp_path, js("express"), "passed to res.redirect().")
    assert r.status == "not_imported" and r.usages == []


def test_advisory_function_names():
    assert advisory_function_names("passed to res.location() and res.redirect().") == {"location", "redirect"}
    assert "template" in advisory_function_names("Command injection via `_.template` in lodash")
    assert advisory_function_names("the affected function() was used") == set()


def test_sample_repo():
    assert find_usage(SAMPLE, js("lodash")).files == ["src/server.js"]
    assert find_usage(SAMPLE, py("Jinja2")).status == "not_imported"
