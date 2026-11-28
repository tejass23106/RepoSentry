#!/usr/bin/env python3
"""Builds the CONTROLLED SYNTHETIC fixture and runs it through the real RepoSentry pipeline.

Everything here is invented by this script with a fixed seed: the packages, advisories, ranges, exploitation
labels, and the noise in the simulated EPSS/KEV feeds. It exists to check that the harness and the pipeline behave
correctly against known answers (normalization, dedup, compatibility). Its RQ1/RQ2 numbers depend on the labelling
rules chosen below, so they illustrate the harness; they are NOT evidence about real repositories.
"""
import json
import os
import random
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "backend"))
os.environ.update(RS_DATABASE_URL="sqlite+pysqlite:///:memory:", RS_DATA_ROOT=tempfile.mkdtemp(), RS_SCANNER_HOME=tempfile.mkdtemp())

from fastapi.testclient import TestClient  # noqa: E402

import app.services.queue as queue  # noqa: E402
import app.worker.jobs as jobs  # noqa: E402
from app.intelligence.enrich import enrich_findings  # noqa: E402
from app.main import app  # noqa: E402
from app.scanners.base import ScannerExecutionResult  # noqa: E402

SEED = 20261116
rnd = random.Random(SEED)
VECTORS = {  # vector -> (documented base score, severity)
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "critical"), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H": (7.4, "high"),
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "medium"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": (5.3, "medium"),
    "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": (3.3, "low")}
VEC = list(VECTORS)


def bump(v, kind):
    M, m, p = map(int, v.split("."))
    return f"{M}.{m}.{p + rnd.randint(1, 3)}" if kind == "patch" else f"{M}.{m + 1}.0" if kind == "minor" else f"{M + 1}.0.0"


def build():
    names = [f"pkg-{i:02d}" for i in range(40)]
    ver = {n: f"{rnd.randint(1, 4)}.{rnd.randint(0, 8)}.{rnd.randint(0, 8)}" for n in names}
    direct, trans = names[:24], names[24:]
    dev = set(rnd.sample(direct, 6))
    parents = {t: rnd.sample(direct, rnd.randint(1, 2)) for t in trans}
    ranges, req = {}, {}  # declared (direct) and required (parent -> child)

    def rng(v, mode):
        M, m, _ = map(int, v.split("."))
        return {"caret": f"^{v}", "tilde": f"~{v}", "star": "*"}[mode]
    for n in direct:
        ranges[n] = rng(ver[n], rnd.choices(["caret", "tilde", "star"], [60, 25, 15])[0])
    for t, ps in parents.items():
        for p in ps:
            req[(p, t)] = rng(ver[t], rnd.choices(["caret", "star"], [70, 30])[0])
    pk = {"": {"name": "controlled", "dependencies": {n: ranges[n] for n in direct if n not in dev},
               "devDependencies": {n: ranges[n] for n in direct if n in dev}}}
    for n in names:
        deps = {c: req[(n, c)] for (p, c) in req if p == n}
        entry = {"version": ver[n], **({"dependencies": deps} if deps else {})}
        ps = parents.get(n)
        if (n in dev) or (ps and all(p in dev for p in ps)):
            entry["dev"] = True
        pk[f"node_modules/{n}"] = entry
    lock = {"name": "controlled", "lockfileVersion": 3, "packages": pk}

    advisories, dup_groups, osv_pk, expected, truth = [], [], [], [], {}
    n_adv = 0
    for n in rnd.sample(names, 30):
        vulns = []
        for _ in range(rnd.choice([1, 1, 2, 3])):
            n_adv += 1
            cve = f"CVE-2030-{1000 + n_adv}"
            vec = rnd.choice(VEC)
            fixed = None if rnd.random() < 0.1 else bump(ver[n], rnd.choices(["patch", "minor", "major"], [60, 25, 15])[0])
            events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
            def v(vid):
                return {"id": vid, "aliases": [cve], "summary": f"{cve} in {n}", "details": "synthetic",
                        "severity": [{"type": "CVSS_V3", "score": vec}],
                        "affected": [{"package": {"name": n, "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": events}]}],
                        "database_specific": {"severity": "HIGH"}}
            vulns.append(v(f"GHSA-{n_adv:04d}"))
            if rnd.random() < 0.2:  # the same issue under a second id
                vulns.append(v(f"OSV-2030-{n_adv:04d}"))
                dup_groups.append([f"GHSA-{n_adv:04d}", f"OSV-2030-{n_adv:04d}"])
            expected.append({"category": "dependency", "id": cve, "where": f"{n}@{ver[n]}", "severity": VECTORS[vec][1]})
            truth[(cve, f"{n}@{ver[n]}")] = VECTORS[vec][0]
        osv_pk.append({"package": {"name": n, "version": ver[n], "ecosystem": "npm"}, "vulnerabilities": vulns})
    osv = {"results": [{"source": {"path": "/ws/package-lock.json", "type": "lockfile"}, "packages": osv_pk}]}

    sg_rules = [("python.lang.security.audit.eval-detected", "ERROR", "high"), ("javascript.express.security.audit.xss", "WARNING", "medium"),
                ("python.lang.security.audit.subprocess-shell-true", "ERROR", "high"), ("generic.secrets.password-in-url", "WARNING", "medium"),
                ("python.flask.security.debug-enabled", "WARNING", "medium"), ("javascript.lang.security.detect-eval", "INFO", "low")]
    sg = []
    for i, (rule, sev, exp_sev) in enumerate(sg_rules):
        sg.append({"check_id": rule, "path": f"/ws/src/mod{i}.py", "start": {"line": 10 + i}, "end": {"line": 10 + i},
                   "extra": {"message": f"{rule} finding", "severity": sev, "lines": f"code{i}()", "metadata": {"confidence": "HIGH"}}})
        expected.append({"category": "sast", "id": rule, "where": f"src/mod{i}.py:{10 + i}", "severity": {"high": "high", "medium": "medium", "low": "low"}[exp_sev]})
    tokens = ["ghp_" + "".join(rnd.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(36)) for _ in range(3)]
    gl = []
    for i, t in enumerate(tokens):
        gl.append({"RuleID": "github-pat", "Description": "GitHub PAT", "File": f"/ws/config{i}.py", "StartLine": 3, "EndLine": 3, "Secret": t,
                   "Match": t, "Fingerprint": f"c{i}:config{i}.py:github-pat:3", "Email": "dev@example.com"})
        expected.append({"category": "secret", "id": "github-pat", "where": f"config{i}.py:3", "severity": "high"})
    tv = {"Results": [{"Target": f"infra/Dockerfile{i}", "Class": "config", "Type": "dockerfile", "Misconfigurations": [{
        "ID": f"DS00{i}", "AVDID": f"AVD-DS-00{i}", "Title": f"Check {i}", "Severity": sev, "Status": "FAIL",
        "CauseMetadata": {"StartLine": 2, "EndLine": 2}}]} for i, sev in enumerate(["HIGH", "MEDIUM", "LOW", "HIGH"])]}
    for i, sev in enumerate(["high", "medium", "low", "high"]):
        expected.append({"category": "iac", "id": f"AVD-DS-00{i}", "where": f"infra/Dockerfile{i}:2", "severity": sev})
    return dict(lock=lock, ranges=ranges, req=req, parents=parents, ver=ver, osv=osv, sg=sg, gl=gl, tv=tv, dup_groups=dup_groups,
                expected=expected, truth=truth, tokens=tokens)


def run(fx):
    class Fake:
        def __init__(self, name, data):
            self.name, self.data = name, data

        def run(self, target, cancel=None):
            raw = json.dumps(self.data).replace("/ws/", target + "/").encode()
            return ScannerExecutionResult(status="completed", version="fixture", duration_ms=1, raw=raw)

    # labels for threat intel (simulated, imperfect on purpose)
    label_of, epss, kev = {}, {}, set()
    for (cve, _), score in fx["truth"].items():
        r = rnd.random()
        p_exp = 0.25 if score >= 9 else 0.12 if score >= 7 else 0.05
        lab = "exploited" if r < p_exp else "likely" if r < p_exp + 0.25 else "unlikely"
        label_of[cve] = lab
        if lab == "exploited":
            epss[cve] = rnd.uniform(0.3, 0.95) if rnd.random() < 0.75 else rnd.uniform(0.001, 0.05)
            (kev.add(cve) if rnd.random() < 0.6 else None)
        elif lab == "likely":
            epss[cve] = rnd.uniform(0.02, 0.4)
            (kev.add(cve) if rnd.random() < 0.05 else None)
        else:
            epss[cve] = rnd.uniform(0.0005, 0.05)
            (kev.add(cve) if rnd.random() < 0.01 else None)

    class Feeds:
        def kev(self):
            return json.dumps({"catalogVersion": "2030.01.01", "dateReleased": "2030-01-01T00:00:00Z",
                               "vulnerabilities": [{"cveID": c, "dateAdded": "2029-12-01"} for c in sorted(kev)]}).encode()

        def epss(self, cves):
            return json.dumps({"data": [{"cve": c, "epss": f"{epss[c]:.5f}", "percentile": "0.5", "date": "2030-01-01"}
                                        for c in cves if c in epss]}).encode()

    def clone(url, sha, dest, cancel=None):
        dest.mkdir(parents=True)
        (dest / "package-lock.json").write_text(json.dumps(fx["lock"]))
        (dest / "package.json").write_text(json.dumps({"dependencies": fx["lock"]["packages"][""]["dependencies"],
                                                       "devDependencies": fx["lock"]["packages"][""]["devDependencies"]}))

    queue.enqueue_scan = lambda s: None
    jobs.assert_public_host = lambda h: None
    jobs.resolve_head = lambda u: ("main", "f" * 40)
    jobs.clone_at_commit = clone
    jobs.build_adapters = lambda: [Fake("semgrep", {"results": fx["sg"]}), Fake("osv-scanner", fx["osv"]),
                                   Fake("gitleaks", fx["gl"]), Fake("trivy", fx["tv"])]
    jobs.enrich_findings = lambda db, f: enrich_findings(db, f, Feeds())
    with TestClient(app) as c:
        pid = c.post("/api/v1/projects", json={"repository_url": "https://github.com/synthetic/controlled-fixture"}).json()["id"]
        sid = c.post(f"/api/v1/projects/{pid}/scans").json()["scan_id"]
        jobs.run_scan(sid)
        body = c.get(f"/api/v1/scans/{sid}/export?format=json").text
    return json.loads(body), body, label_of


def semver_violates(rng, target):
    """Independent rule used only for ground truth (deliberately not the code under test)."""
    if rng == "*":
        return False
    cur = tuple(int(x) for x in rng[1:].split("."))
    t = tuple(int(x) for x in target.split("."))
    if rng.startswith("^"):
        return t[0] != cur[0]
    return t[:2] != cur[:2]  # tilde


def main():
    fx = build()
    export, body, label_of = run(fx)
    assert all(t not in body for t in fx["tokens"]), "secret leaked into export"
    assert "dev@example.com" not in body
    finds = export["findings"]
    weight = {"exploited": 10, "likely": 3, "unlikely": 1}
    ref, dep_by = {}, {}
    for d in finds:
        if d["category"] == "dependency":
            ref[d["display_id"]] = weight[label_of[d["cve_id"]]]
        elif d["category"] == "secret":
            ref[d["display_id"]] = 10 if d["file_path"] == "config0.py" else 3
        elif d["category"] == "sast":
            ref[d["display_id"]] = 3 if d["severity"] == "high" else 1
        else:
            ref[d["display_id"]] = 2 if d["severity"] == "high" else 1
    invalid = []
    for c in export["remediation_candidates"]:
        n = c["package"]
        cons = ([fx["ranges"][n]] if n in fx["ranges"] else []) + [r for (p, ch), r in fx["req"].items() if ch == n]
        if any(semver_violates(r, c["target_version"]) for r in cons):
            invalid.append(f'{n}@{c["current_version"]}->{c["target_version"]}')
    labels = {"reference_weights": ref, "invalid_actions": sorted(set(invalid)), "expected_findings": fx["expected"],
              "duplicate_groups": fx["dup_groups"],
              "notes": "Synthetic. Reference weights: exploited=10, likely=3, unlikely=1 (dependencies); secrets 10/3; SAST 3/1; IaC 2/1."}
    (HERE / "scan_export.json").write_text(json.dumps(export, indent=1))
    (HERE / "labels.json").write_text(json.dumps(labels, indent=1))
    print(f"findings={len(finds)} candidates={len(export['remediation_candidates'])} invalid_ground_truth={len(set(invalid))} "
          f"dup_groups={len(fx['dup_groups'])} state={export['scan']['state']}")


if __name__ == "__main__":
    main()
