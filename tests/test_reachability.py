from conftest import NODE_REPO, PY_REPO, SAMPLE

from triage_agent.models import Dependency
from triage_agent.reachability import advisory_function_names, find_usage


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
    (tmp_path / "m.py").write_text('"""import yaml"""\n# import yaml\nfrom . import yaml\n')
    assert find_usage(tmp_path, py("PyYAML")).status == "not_imported"


def test_packages_loaded_by_name_are_unknown(tmp_path):
    # Django loads INSTALLED_APPS by name; grunt loads plugins by name.
    (tmp_path / "settings.py").write_text('INSTALLED_APPS = [\n    "django.contrib.admin",\n    "crispy_forms",\n]\n')
    (tmp_path / "Gruntfile.js").write_text('module.exports = g => {\n  g.loadNpmTasks("grunt-contrib-watch");\n};\n')
    r = find_usage(tmp_path, py("django-crispy-forms"))
    assert r.status == "unknown" and r.reason.endswith("settings.py:3") and r.usages[0].kind == "string_ref"
    assert find_usage(tmp_path, js("grunt-contrib-watch")).reason.endswith("Gruntfile.js:2")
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


def test_not_imported_but_required_by_an_imported_package(tmp_path):
    from triage_agent.models import Finding
    from triage_agent.reachability import mark_required_by

    (tmp_path / "app.py").write_text("import requests\nrequests.get('https://example.com')\n")
    (tmp_path / "test_x.py").write_text("import pytest\n")
    req = Finding(py("requests"), requires=["urllib3", "idna"])
    pt = Finding(py("pytest"), requires=["pluggy"])
    urllib3 = Finding(py("urllib3"))
    pluggy = Finding(py("pluggy"))
    lonely = Finding(py("Jinja2"))
    for f in (urllib3, pluggy, lonely):
        f.usage = find_usage(tmp_path, f.dependency).to_dict()
    mark_required_by(tmp_path, [req, pt, urllib3, pluggy, lonely])
    assert urllib3.usage["status"] == "unknown" and "required by requests" in urllib3.usage["reason"]
    assert pluggy.usage["status"] == "not_imported"  # its parent is only used by tests
    assert lonely.usage["status"] == "not_imported"


def test_required_by_walks_a_chain(tmp_path):
    from triage_agent.models import Finding
    from triage_agent.reachability import mark_required_by

    (tmp_path / "s.js").write_text("const axios = require('axios');\n")
    top = Finding(js("axios"), requires=["follow-redirects"])
    mid = Finding(js("follow-redirects"), requires=["debug"])
    leaf = Finding(js("debug"))
    leaf.usage = find_usage(tmp_path, leaf.dependency).to_dict()
    mark_required_by(tmp_path, [top, mid, leaf])
    assert leaf.usage["required_by"] == ["axios", "follow-redirects"]
    assert "axios -> follow-redirects" in leaf.usage["reason"]


def test_usage_is_scoped_to_each_manifests_folder(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text('{"dependencies": {"lodash": "4.17.20"}}')
    (tmp_path / "frontend" / "app.js").write_text("const _ = require('lodash');\n")
    (tmp_path / "server.js").write_text("console.log('no lodash here');\n")
    (tmp_path / "requirements").mkdir()
    (tmp_path / "requirements" / "base.txt").write_text("")
    (tmp_path / "app.py").write_text("import yaml\n")
    root_dep = Dependency("lodash", "npm", "4.17.15", "", "package.json")
    front_dep = Dependency("lodash", "npm", "4.17.20", "", "frontend/package.json")
    assert find_usage(tmp_path, root_dep).status == "not_imported"  # frontend/ has its own manifest
    assert find_usage(tmp_path, front_dep).files == ["frontend/app.js"]
    # requirements/base.txt covers the folder above it
    assert find_usage(tmp_path, Dependency("PyYAML", "PyPI", "5.1", "", "requirements/base.txt")).files == ["app.py"]


def test_python_advisory_calls_must_be_on_the_package(tmp_path):
    # Pillow's advisories name load(); yaml.load() in the same file is not a Pillow call.
    (tmp_path / "a.py").write_text("import yaml\nfrom PIL import Image\nyaml.load(s)\nImage.open(f).load()\n"
                                   "im = Image.open(f)\n")
    r = find_usage(tmp_path, py("Pillow"), "Calling load() or open() on a crafted image")
    calls = {u.line for u in r.usages if u.kind == "advisory_call"}
    assert calls == {4, 5}


def test_dev_tooling_mentions_are_flagged(tmp_path):
    (tmp_path / "app.py").write_text("print(1)\n")
    (tmp_path / ".pre-commit-config.yaml").write_text("repos:\n  - repo: https://x/black\n    hooks:\n      - id: black\n")
    (tmp_path / "Procfile").write_text("web: gunicorn app:app\n")
    black = find_usage(tmp_path, py("black"))
    assert black.status == "unknown" and black.dev_tool
    gunicorn = find_usage(tmp_path, py("gunicorn"))
    assert gunicorn.status == "unknown" and not gunicorn.dev_tool


def test_import_name_guesses():
    from triage_agent.reachability import python_import_names as names
    assert names("GitPython") == ["git"] and names("social-auth-core") == ["social_core"]
    assert "allauth" in names("django-allauth") and "jose" in names("python-jose")
    assert "psycopg2" in names("psycopg2-binary") and "zope.interface" in names("zope.interface")
    assert names("Flask-Login") == ["flask_login"]


def test_import_that_is_never_used(tmp_path):
    (tmp_path / "config.js").write_text('const _ = require("underscore");\nmodule.exports = {};\n')
    (tmp_path / "poly.js").write_text('import "core-js";\nrequire("dotenv").config();\n')
    (tmp_path / "a.py").write_text("import yaml\nfrom PIL import *\n")
    u = find_usage(tmp_path, js("underscore"))
    assert u.status == "imported" and u.unused and "never used" in u.reason
    assert not find_usage(tmp_path, js("core-js")).unused  # side-effect import
    assert not find_usage(tmp_path, js("dotenv")).unused
    assert find_usage(tmp_path, py("PyYAML")).unused
    assert not find_usage(tmp_path, py("Pillow")).unused  # star import: can't tell
