import json

import httpx
import pytest

from triage_agent import sources


def client_for(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def batch_handler(vulns_for, calls, page=None):
    """Fake /v1/querybatch: vulns_for(name, version) -> ids; page maps (name, token) -> (ids, next token)."""

    def handler(req):
        assert str(req.url) == sources.OSV_BATCH
        qs = json.loads(req.content)["queries"]
        calls.append(qs)
        results = []
        for q in qs:
            name, version, token = q["package"]["name"], q["version"], q.get("page_token")
            if page and (name, token) in page:
                ids, nxt = page[(name, token)]
            else:
                ids, nxt = vulns_for(name, version), None
            r = {"vulns": [{"id": i, "modified": "2026-01-01T00:00:00Z"} for i in ids]} if ids else {}
            if nxt:
                r["next_page_token"] = nxt
            results.append(r)
        return httpx.Response(200, json={"results": results})

    return handler


def test_results_map_back_to_pairs_in_query_order():
    calls = []
    data = {"requests": ["PYSEC-1", "GHSA-a"], "flask": [], "jinja2": ["GHSA-j"]}
    pairs = [("requests", "2.25.0"), ("flask", "2.0.0"), ("jinja2", "2.11.2")]
    out = sources.query_osv_batch(pairs, client_for(batch_handler(lambda n, v: data[n], calls)))
    assert out == {("requests", "2.25.0"): ["PYSEC-1", "GHSA-a"], ("flask", "2.0.0"): [],
                   ("jinja2", "2.11.2"): ["GHSA-j"]}
    assert [q["package"] for q in calls[0]] == [{"name": n, "ecosystem": "PyPI"} for n, _ in pairs]
    assert [q["version"] for q in calls[0]] == ["2.25.0", "2.0.0", "2.11.2"]


def test_empty_results_and_no_pairs():
    calls = []
    out = sources.query_osv_batch([("flask", "3.0.0")], client_for(batch_handler(lambda n, v: [], calls)))
    assert out == {("flask", "3.0.0"): []}
    assert sources.query_osv_batch([], client_for(batch_handler(lambda n, v: [], calls))) == {}
    assert len(calls) == 1  # nothing to ask, no request


def test_next_page_token_requeries_only_those_packages():
    calls = []
    page = {("django", None): (["A", "B"], "tok1"), ("django", "tok1"): (["C"], "tok2"),
            ("django", "tok2"): (["D"], None)}
    pairs = [("django", "3.2.0"), ("flask", "2.0.0")]
    out = sources.query_osv_batch(pairs, client_for(batch_handler(lambda n, v: ["F"], calls, page)))
    assert out[("django", "3.2.0")] == ["A", "B", "C", "D"]
    assert out[("flask", "2.0.0")] == ["F"]
    assert len(calls) == 3
    assert [q["package"]["name"] for q in calls[1]] == ["django"] and calls[1][0]["page_token"] == "tok1"
    assert calls[2][0]["page_token"] == "tok2"


def test_chunks_at_1000_queries():
    calls = []
    pairs = [(f"pkg{i}", "1.0") for i in range(2001)]
    out = sources.query_osv_batch(pairs, client_for(batch_handler(lambda n, v: [f"ID-{n}"], calls)))
    assert [len(c) for c in calls] == [1000, 1000, 1]
    assert out[("pkg0", "1.0")] == ["ID-pkg0"] and out[("pkg2000", "1.0")] == ["ID-pkg2000"]
    assert out[("pkg1000", "1.0")] == ["ID-pkg1000"]  # first query of the second chunk


def test_duplicate_pairs_are_asked_once():
    calls = []
    out = sources.query_osv_batch([("a", "1"), ("a", "1")], client_for(batch_handler(lambda n, v: ["X"], calls)))
    assert out == {("a", "1"): ["X"]} and len(calls[0]) == 1


def test_non_200_fails_with_a_clear_error():
    c = client_for(lambda req: httpx.Response(503, text="Service Unavailable"))
    with pytest.raises(sources.OSVError, match="HTTP 503"):
        sources.query_osv_batch([("a", "1")], c)


def test_timeout_fails_with_a_clear_error():
    def handler(req):
        raise httpx.ReadTimeout("slow", request=req)

    with pytest.raises(sources.OSVError, match="timed out after 10s"):
        sources.query_osv_batch([("a", "1")], client_for(handler))


def test_wrong_number_of_results_is_an_error():
    c = client_for(lambda req: httpx.Response(200, json={"results": []}))
    with pytest.raises(sources.OSVError, match="0 results for 1 queries"):
        sources.query_osv_batch([("a", "1")], c)


def test_single_query_follows_pages():
    def handler(req):
        assert str(req.url) == sources.OSV_QUERY
        body = json.loads(req.content)
        if body.get("page_token") == "t":
            return httpx.Response(200, json={"vulns": [{"id": "B"}]})
        return httpx.Response(200, json={"vulns": [{"id": "A"}], "next_page_token": "t"})

    assert sources.query_osv("django", "3.2.0", client_for(handler)) == ["A", "B"]


def test_gather_reports_osv_failure_instead_of_crashing():
    from triage_agent.models import Dependency

    def handler(req):
        if "osv.dev" in str(req.url):
            return httpx.Response(500)
        return httpx.Response(200, json={"info": {"version": "9.9"}})

    findings = sources.gather([Dependency("a", "PyPI", "1.0", "a==1.0", "requirements.txt")], client_for(handler))
    assert findings[0].advisories == [] and "HTTP 500" in sources.advisory_error
