import uuid

import pytest

from tests.test_remediation_api import API, plans, scanned

DEFAULT_WEIGHTS = {"impact": 0.35, "threat": 0.3, "context": 0.2, "evidence": 0.15}


def body(**over):
    b = {"name": "Mine", "weights": {"impact": 35, "threat": 30, "context": 20, "evidence": 15},
         "effort_table": {"patch": 1, "minor": 2, "major": 5, "conflict": 8, "unknown": 3}, "excluded_packages": [],
         "only_constraint_consistent": False}
    return {**b, **over}


def create(client, **over):
    r = client.post(f"{API}/policies", json=body(**over))
    assert r.status_code == 201, r.text
    return r.json()


def test_a_built_in_default_exists_and_matches_the_engine(client):
    ps = client.get(f"{API}/policies").json()
    assert len(ps) == 1 and ps[0]["is_default"] and ps[0]["name"] == "Default"
    assert ps[0]["weights"] == DEFAULT_WEIGHTS and ps[0]["effort_table"] == {"patch": 1, "minor": 2, "major": 5, "conflict": 8, "unknown": 3}
    assert ps[0]["excluded_packages"] == [] and ps[0]["only_constraint_consistent"] is False


def test_weights_are_relative_and_stored_as_fractions(client):
    p = create(client, weights={"impact": 2, "threat": 1, "context": 1, "evidence": 0})
    assert p["weights"] == {"impact": 0.5, "threat": 0.25, "context": 0.25, "evidence": 0.0}
    assert p["is_default"] is False and client.get(f"{API}/policies/{p['id']}").json() == p


@pytest.mark.parametrize("patch", [
    {"name": ""}, {"name": "   "}, {"name": "x" * 61},
    {"weights": {"impact": 1, "threat": 1, "context": 1}}, {"weights": {"impact": 1, "threat": 1, "context": 1, "evidence": 1, "extra": 1}},
    {"weights": {"impact": -1, "threat": 1, "context": 1, "evidence": 1}}, {"weights": {"impact": 0, "threat": 0, "context": 0, "evidence": 0}},
    {"weights": {"impact": "abc", "threat": 1, "context": 1, "evidence": 1}}, {"weights": {"impact": 1e9, "threat": 1, "context": 1, "evidence": 1}},
    {"effort_table": {"patch": 1, "minor": 2, "major": 5, "conflict": 8}}, {"effort_table": {"patch": 0, "minor": 2, "major": 5, "conflict": 8, "unknown": 3}},
    {"effort_table": {"patch": 1, "minor": 2, "major": 51, "conflict": 8, "unknown": 3}}, {"effort_table": {"patch": 1.5, "minor": 2, "major": 5, "conflict": 8, "unknown": 3}},
    {"excluded_packages": ["bad name"]}, {"excluded_packages": ["a;rm -rf"]}, {"excluded_packages": ["x" * 101]},
    {"excluded_packages": [f"p{i}" for i in range(101)]}, {"excluded_packages": "lodash"},
])
def test_invalid_policies_are_rejected_with_the_error_envelope(client, patch):
    r = client.post(f"{API}/policies", json=body(**patch))
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR" and r.json()["error"]["details"]["errors"]


def test_excluded_packages_are_trimmed_and_deduplicated(client):
    assert create(client, excluded_packages=[" lodash ", "lodash", "", "@scope/pkg"])["excluded_packages"] == ["lodash", "@scope/pkg"]


def test_names_are_unique_and_update_works(client):
    a = create(client, name="A")
    assert client.post(f"{API}/policies", json=body(name="A")).json()["error"]["code"] == "POLICY_EXISTS"
    b = create(client, name="B")
    assert client.put(f"{API}/policies/{b['id']}", json=body(name="A")).status_code == 409
    r = client.put(f"{API}/policies/{a['id']}", json=body(name="A2", effort_table={"patch": 4, "minor": 4, "major": 4, "conflict": 9, "unknown": 4}))
    assert r.status_code == 200 and r.json()["name"] == "A2" and r.json()["effort_table"]["patch"] == 4 and r.json()["updated_at"] >= a["updated_at"]
    assert client.put(f"{API}/policies/{uuid.uuid4()}", json=body()).status_code == 404


def test_exactly_one_default_and_the_default_cannot_be_deleted(client):
    a, b = create(client, name="A"), create(client, name="B")
    r = client.post(f"{API}/policies/{b['id']}/default")
    assert r.status_code == 200 and r.json()["is_default"]
    ps = client.get(f"{API}/policies").json()
    assert [p["name"] for p in ps if p["is_default"]] == ["B"] and ps[0]["name"] == "B"
    d = client.delete(f"{API}/policies/{b['id']}")
    assert d.status_code == 409 and d.json()["error"]["code"] == "POLICY_IS_DEFAULT"
    assert client.delete(f"{API}/policies/{a['id']}").status_code == 204 and client.get(f"{API}/policies/{a['id']}").status_code == 404
    assert client.post(f"{API}/policies/{uuid.uuid4()}/default").status_code == 404


def test_policy_count_is_capped(client):
    client.get(f"{API}/policies")
    for i in range(49):
        create(client, name=f"p{i}")
    r = client.post(f"{API}/policies", json=body(name="one-too-many"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "POLICY_LIMIT"


# ---------------------------------------------------------------- policies change results
def test_scoring_weights_apply_to_new_scans_and_each_scan_keeps_its_snapshot(client, monkeypatch):
    p = create(client, name="impact-only", weights={"impact": 1, "threat": 0, "context": 0, "evidence": 0})
    client.post(f"{API}/policies/{p['id']}/default")
    _, sid = scanned(client, monkeypatch)
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["policy_snapshot"]["name"] == "impact-only" and scan["policy_snapshot"]["weights"]["threat"] == 0.0
    lod = client.get(f"{API}/scans/{sid}/findings?q=CVE-2021-23337").json()["items"][0]
    lp = client.get(f"{API}/scans/{sid}/findings?q=CVE-2099-0001").json()["items"][0]
    assert lod["score"] == 98.0 and lp["score"] == 74.0  # CVSS x10 only: threat and context ignored
    detail = client.get(f"{API}/findings/{lod['id']}").json()
    assert detail["score_breakdown"]["weights"] == {"impact": 1.0, "threat": 0.0, "context": 0.0, "evidence": 0.0}
    # changing the default later does not rewrite history
    first = client.get(f"{API}/policies").json()
    other = next(x for x in first if x["name"] == "Default")
    client.post(f"{API}/policies/{other['id']}/default")
    assert client.get(f"{API}/scans/{sid}").json()["policy_snapshot"]["name"] == "impact-only"
    client.delete(f"{API}/policies/{p['id']}")  # deleting the policy keeps the scan's record
    assert client.get(f"{API}/scans/{sid}").json()["policy_snapshot"]["weights"]["impact"] == 1.0
    export = client.get(f"{API}/scans/{sid}/export?format=json").json()
    assert export["policy"]["name"] == "impact-only" and export["scoring"]["weights"]["impact"] == 1.0


def test_default_weights_give_different_scores_than_impact_only(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    assert client.get(f"{API}/scans/{sid}").json()["policy_snapshot"]["name"] == "Default"
    lp = client.get(f"{API}/scans/{sid}/findings?q=CVE-2099-0001").json()["items"][0]
    assert lp["score"] == 74.4  # (74*.35 + 75*.20) / .55: context (prod, direct) now participates
    detail = client.get(f"{API}/findings/{lp['id']}").json()
    assert detail["score_breakdown"]["weights"] == DEFAULT_WEIGHTS and detail["score_breakdown"]["components"]["context"]["available"]


def test_effort_classes_follow_the_policy_chosen_for_the_plan(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    base = plans(client, sid, algorithm="cpsat")["cpsat"]
    assert base["total_effort"] == 17 and base["settings"]["policy"]["source"] == "scan"
    p = create(client, name="patch2", effort_table={"patch": 2, "minor": 2, "major": 5, "conflict": 8, "unknown": 3})
    alt = plans(client, sid, algorithm="cpsat", policy_id=p["id"])["cpsat"]
    assert alt["total_effort"] == 21 and alt["settings"]["policy"]["name"] == "patch2" and alt["settings"]["policy"]["source"] == "request"
    assert alt["settings"]["effort_table"]["patch"] == 2
    assert {a["effort_units"] for a in alt["actions"] if a["update_class"] == "patch"} == {2}
    again = client.get(f"{API}/remediation-plans/{alt['id']}").json()
    assert {a["effort_units"] for a in again["actions"] if a["update_class"] == "patch"} == {2}  # stored with the plan


def test_a_plan_without_a_policy_uses_the_scans_own_snapshot_even_after_the_default_changes(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    d = client.get(f"{API}/policies").json()[0]
    client.put(f"{API}/policies/{d['id']}", json=body(name="Default", effort_table={"patch": 3, "minor": 3, "major": 3, "conflict": 9, "unknown": 3}))
    same = plans(client, sid, algorithm="cpsat")["cpsat"]
    assert same["total_effort"] == 17 and same["settings"]["policy"]["effort_table"]["patch"] == 1  # the scan's snapshot
    new = plans(client, sid, algorithm="cpsat", policy_id=d["id"])["cpsat"]
    assert new["total_effort"] == 4 * 3 + 9 + 3 and new["settings"]["policy"]["effort_table"]["patch"] == 3


def test_excluded_packages_are_not_proposed_and_say_why(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    p = create(client, name="no-lodash", excluded_packages=["LODASH"])  # case-insensitive
    c = plans(client, sid, policy_id=p["id"], algorithm="cpsat")["cpsat"]
    assert "lodash" not in {a["package_name"] for a in c["actions"]}
    pol = [e for e in c["excluded"] if e["reason"] == "policy_excluded"]
    assert {e["label"].split()[0] for e in pol} == {"lodash"} and all("excluded by policy 'no-lodash'" in e["detail"] for e in pol)
    uncovered = [e for e in c["excluded"] if e["kind"] == "finding" and e["reason"] == "no_eligible_candidate"]
    assert len(uncovered) == 2 and all("lodash" in e["label"].lower() for e in uncovered)  # its two findings now have no update


def test_the_consistent_only_default_applies_without_the_request_flag(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    p = create(client, name="strict", only_constraint_consistent=True)
    c = plans(client, sid, policy_id=p["id"], algorithm="cpsat")["cpsat"]
    assert {a["package_name"] for a in c["actions"]} == {"lodash", "minimist", "node-fetch", "semver"} and c["total_effort"] == 4
    reasons = {e["label"].split()[0]: e["detail"] for e in c["excluded"] if e["reason"] == "policy_excluded"}
    assert "'conflict'" in reasons["axios"] and "'major_review'" in reasons["debug"]
    assert c["settings"]["only_constraint_consistent"] is True


def test_unknown_policy_is_a_404_and_the_pdf_names_the_policy(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    r = client.post(f"{API}/scans/{sid}/remediation-plans", json={"budget": 5, "policy_id": str(uuid.uuid4())})
    assert r.status_code == 404 and r.json()["error"]["code"] == "POLICY_NOT_FOUND"
    import io
    from pypdf import PdfReader
    pdf = client.get(f"{API}/scans/{sid}/export?format=pdf")
    text = " ".join(" ".join(p.extract_text().split()) for p in PdfReader(io.BytesIO(pdf.content)).pages)
    assert "Policy Default" in text
