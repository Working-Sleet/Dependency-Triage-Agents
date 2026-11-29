import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from triage_agent import reachability, sources

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PY_REPO = FIXTURES / "py_repo"
NODE_REPO = FIXTURES / "node_repo"
SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-repo"


def osv_vuln(vid, pkg, eco, fixed, summary, details="", vector=None, label=None):
    v = {"id": vid, "summary": summary, "details": details, "aliases": [],
         "affected": [{"package": {"name": pkg, "ecosystem": eco},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
         "references": [{"type": "ADVISORY", "url": f"https://osv.dev/vulnerability/{vid}"}]}
    if vector:
        v["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if label:
        v["database_specific"] = {"severity": label}
    return v


CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
HIGH = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"  # 7.2
MED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"  # 6.1

# (ecosystem, name) -> advisories at every version we query in the fixtures
VULNS = {
    ("npm", "lodash"): [osv_vuln("GHSA-lodash", "lodash", "npm", "4.17.21", "Command Injection in lodash",
                                 "lodash versions prior to 4.17.21 are vulnerable to Command Injection "
                                 "via the template function.", HIGH, "HIGH")],
    ("npm", "express"): [osv_vuln("GHSA-express", "express", "npm", "4.19.2", "Open redirect in express",
                                  "Open redirect when user-provided URLs are passed to res.location() and "
                                  "res.redirect().", MED, "MODERATE")],
    ("npm", "left-pad"): [osv_vuln("GHSA-leftpad", "left-pad", "npm", "1.3.1", "DoS in left-pad", "", CRIT)],
    ("npm", "minimist"): [osv_vuln("GHSA-minimist", "minimist", "npm", "1.2.6", "Prototype pollution", "",
                                   CRIT, "CRITICAL")],
    ("npm", "mocha"): [osv_vuln("GHSA-mocha", "mocha", "npm", "10.1.0", "ReDoS in mocha", "", None, "HIGH")],
    ("PyPI", "requests"): [osv_vuln("PYSEC-requests", "requests", "PyPI", "2.31.0", "Proxy-Authorization leak",
                                    "", MED)],
    ("PyPI", "PyYAML"): [osv_vuln("PYSEC-pyyaml", "PyYAML", "PyPI", "5.4", "Arbitrary code execution in PyYAML",
                                  "The full_load and load() functions with FullLoader run arbitrary code.", CRIT)],
    ("PyPI", "Jinja2"): [osv_vuln("PYSEC-jinja", "Jinja2", "PyPI", "2.11.3", "ReDoS in Jinja2", "", MED)],
}
LATEST = {"lodash": "4.17.21", "express": "5.1.0", "axios": "1.7.0", "left-pad": "1.3.0", "minimist": "1.2.8",
          "mocha": "11.0.0", "@types/node": "22.0.0", "react": "18.2.0", "requests": "2.32.3", "Jinja2": "3.1.4",
          "flask": "3.0.0", "PyYAML": "6.0.2", "beautifulsoup4": "4.12.3", "gunicorn": "23.0.0",
          "urllib3": "2.2.0", "certifi": "2024.8.30", "pytest": "8.3.0"}


class FakeOSV:
    """httpx transport serving fake npm, PyPI and OSV responses; counts requests."""

    def __init__(self, fail_osv=False):
        self.requests = []
        self.fail_osv = fail_osv
        self.by_id = {v["id"]: v for vs in VULNS.values() for v in vs}

    def __call__(self, req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        self.requests.append(url)
        if url.startswith("https://registry.npmjs.org/"):
            name = url.split("registry.npmjs.org/")[1].rsplit("/latest", 1)[0].replace("%2F", "/")
            return httpx.Response(200, json={"version": LATEST.get(name, "0.0.1")})
        if url.startswith("https://pypi.org/pypi/"):
            return httpx.Response(200, json={"info": {"version": LATEST.get(url.split("/")[4], "0.0.1")}})
        if self.fail_osv and "osv.dev" in url:
            return httpx.Response(503)
        if url == sources.OSV_BATCH:
            qs = json.loads(req.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": v["id"]} for v in VULNS.get((q["package"]["ecosystem"], q["package"]["name"]), [])]}
                for q in qs]})
        if url.startswith("https://api.osv.dev/v1/vulns/"):
            return httpx.Response(200, json=self.by_id[url.rsplit("/", 1)[1]])
        return httpx.Response(404)

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.fixture
def fake_osv(monkeypatch):
    """Route the CLI's HTTP through FakeOSV."""
    fake = FakeOSV()
    real = sources.gather
    monkeypatch.setattr(sources, "gather", lambda deps, client=None, **kw: real(deps, fake.client(), **kw))
    return fake


@pytest.fixture(autouse=True)
def _clear_scan_caches():
    for c in (reachability._PY_CACHE, reachability._TOOLING_CACHE, reachability._FILES_CACHE,
              reachability._MANIFESTS_CACHE, reachability._PARENT_CACHE):
        c.clear()


class FakeClaude:
    """Stands in for anthropic.Anthropic(); returns `payload` as the model's JSON text."""

    def __init__(self, payload, stop_reason="end_turn"):
        self.calls = []
        msg = SimpleNamespace(stop_reason=stop_reason,
                              content=[SimpleNamespace(type="text", text=json.dumps(payload))])
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: self.calls.append(kw) or msg))
