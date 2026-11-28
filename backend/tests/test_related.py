import json

from app.correlation.dedup import deduplicate
from app.correlation.related import MAX_LINKS, mark_possibly_related
from app.normalization import normalize
from app.normalization.common import display_id
from tests.helpers import patch_worker
from tests.test_findings_api import API

ROOT = "/ws"


def sg(path, line, rule="r.eval", cwe="CWE-95: Eval", lines=None):
    return {"check_id": rule, "path": f"{ROOT}/{path}", "start": {"line": line}, "end": {"line": line},
            "extra": {"message": f"{rule} at {line}", "severity": "ERROR", "lines": lines or f"code{line}()", "metadata": {"cwe": [cwe]}}}


def run(results):
    fs = deduplicate(normalize("semgrep", {"results": results}, None, ROOT))
    mark_possibly_related(fs)
    return {f.line_start if f.file_path else f.title: f for f in fs}, fs


def rel(f):
    return {r["display_id"]: r["reason"] for r in f.source_metadata.get("possibly_related", [])}


def test_nearby_sast_findings_with_the_same_rule_are_linked_both_ways_and_not_merged():
    by_line, fs = run([sg("a.py", 10), sg("a.py", 12)])
    assert len(fs) == 2  # never merged
    a, b = by_line[10], by_line[12]
    assert rel(a) == {display_id(b.dedup_key): "Same rule on nearby lines of the same file."} and display_id(a.dedup_key) in rel(b)


def test_same_weakness_different_rules_is_linked_with_the_cwe_named():
    by_line, _ = run([sg("a.py", 10, rule="r.one"), sg("a.py", 11, rule="r.two")])
    assert "same weakness (CWE-95)" in list(rel(by_line[10]).values())[0]


def test_far_apart_other_files_or_unrelated_weaknesses_are_not_linked():
    by_line, fs = run([sg("a.py", 10), sg("a.py", 40), sg("b.py", 11), sg("a.py", 12, rule="r.other", cwe="CWE-79: XSS")])
    assert all("possibly_related" not in f.source_metadata or f.file_path == "a.py" for f in fs)
    assert rel(by_line[40]) == {} and not any(f.file_path == "b.py" and f.source_metadata.get("possibly_related") for f in fs)
    assert rel(by_line[10]) != {} or rel(by_line[12]) == {}  # 10 and 12 share the rule only when rules match: here they do not
    other = next(f for f in fs if f.line_start == 12)
    assert rel(other) == {}


def test_secret_in_several_commits_is_linked():
    gl = [{"RuleID": "github-pat", "Description": "d", "File": f"{ROOT}/c.py", "StartLine": 1, "EndLine": 1, "Fingerprint": f"{c}:c.py:github-pat:1"} for c in ("c1", "c2")]
    fs = deduplicate(normalize("gitleaks", gl, None, ROOT))
    mark_possibly_related(fs)
    assert len(fs) == 2 and all("another line or commit" in list(rel(f).values())[0] for f in fs)


def test_same_advisory_on_two_versions_of_a_package_is_linked_but_one_version_is_merged_not_linked():
    from tests.remfixtures import vuln, pkg, V74
    v = lambda ver: pkg("minimist", ver, [vuln("GHSA-x", "CVE-2020-7598", V74, [("0", "1.2.3")], "minimist")])  # noqa: E731
    data = {"results": [{"source": {"path": "/ws/package-lock.json"}, "packages": [v("1.2.0"), v("0.0.8")]}]}
    fs = deduplicate(normalize("osv-scanner", data, None, ROOT))
    mark_possibly_related(fs)
    assert len(fs) == 2 and all("another version of this package" in list(rel(f).values())[0] for f in fs)


def test_links_are_capped_and_deterministic():
    results = [sg("big.py", 10 + i % 3, lines=f"unique{i}()") for i in range(40)]
    _, fs = run(results)
    assert all(len(f.source_metadata.get("possibly_related", [])) <= MAX_LINKS for f in fs)
    _, fs2 = run(list(reversed(results)))
    assert {display_id(f.dedup_key): f.source_metadata.get("possibly_related") for f in fs} == {display_id(f.dedup_key): f.source_metadata.get("possibly_related") for f in fs2}


def test_api_detail_lists_related_findings_with_titles(client, monkeypatch):
    from tests import fixtures as fx
    from tests.test_findings_api import PLAN
    raws = {**fx.raws(), "semgrep": json.dumps({"results": [sg("a.py", 10), sg("a.py", 11)]}).encode()}
    patch_worker(monkeypatch, "c" * 40, PLAN, raws=raws)
    from app.worker.jobs import run_scan
    pid = client.post(f"{API}/projects", json={"repository_url": "https://github.com/acme/rel"}).json()["id"]
    sid = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    run_scan(sid)
    items = client.get(f"{API}/scans/{sid}/findings?category=sast").json()["items"]
    assert len(items) == 2
    d = client.get(f"{API}/findings/{items[0]['id']}").json()
    assert len(d["related"]) == 1 and d["related"][0]["id"] == items[1]["id"] and d["related"][0]["reason"].startswith("Same rule")
    assert d["related"][0]["title"] and d["related"][0]["severity"]
    other = client.get(f"{API}/scans/{sid}/findings?category=secret").json()["items"][0]
    assert client.get(f"{API}/findings/{other['id']}").json()["related"] == []
