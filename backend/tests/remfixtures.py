"""A small npm project whose lockfile and advisories exercise bundling, compatibility and no-fix cases."""
import json

V98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V74 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"
V61 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
V53 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


def vuln(vid, cve, vector, ranges, pkg):
    events = []
    for intro, fixed in ranges:
        events.append({"introduced": intro})
        if fixed:
            events.append({"fixed": fixed})
    return {"id": vid, "aliases": [cve], "summary": f"{vid} in {pkg}", "details": "details",
            "severity": [{"type": "CVSS_V3", "score": vector}],
            "affected": [{"package": {"name": pkg, "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": events}]}],
            "database_specific": {"severity": "HIGH"}}


def pkg(name, version, vulns):
    return {"package": {"name": name, "version": version, "ecosystem": "npm"}, "vulnerabilities": vulns}


OSV = {"results": [{"source": {"path": "/ws/package-lock.json", "type": "lockfile"}, "packages": [
    pkg("lodash", "4.17.15", [vuln("GHSA-lod-0001", "CVE-2020-8203", V74, [("0", "4.17.19")], "lodash"),
                              vuln("GHSA-lod-0002", "CVE-2021-23337", V98, [("0", "4.17.21")], "lodash")]),
    pkg("node-fetch", "2.6.0", [vuln("GHSA-nf-0001", "CVE-2022-0235", V61, [("0", "2.6.7")], "node-fetch")]),
    pkg("axios", "0.21.0", [vuln("GHSA-ax-0001", "CVE-2023-45857", V61, [("0", "1.6.0")], "axios")]),
    pkg("semver", "5.7.0", [vuln("GHSA-sv-0001", "CVE-2022-25883", V53,
                                 [("0", "5.7.2"), ("6.0.0", "6.3.1"), ("7.0.0", "7.5.2")], "semver")]),
    pkg("debug", "2.6.8", [vuln("GHSA-db-0001", "CVE-2017-16137", V53, [("0", "3.1.0")], "debug")]),
    pkg("minimist", "1.2.0", [vuln("GHSA-mi-0001", "CVE-2020-7598", V61, [("0", "1.2.3")], "minimist"),
                              vuln("GHSA-mi-0002", "CVE-2021-44906", V98, [("0", "1.2.6")], "minimist")]),
    pkg("left-pad", "1.3.0", [vuln("GHSA-lp-0001", "CVE-2099-0001", V74, [("0", None)], "left-pad")]),
]}]}

LOCK = {"name": "demo", "lockfileVersion": 3, "packages": {
    "": {"name": "demo", "dependencies": {"lodash": "^4.17.15", "node-fetch": "^2.6.0", "axios": "^0.21.0",
                                          "foo": "^1.0.0", "express": "^4.0.0", "left-pad": "^1.3.0"},
         "devDependencies": {"mkdirp": "^1.0.0"}},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/node-fetch": {"version": "2.6.0"},
    "node_modules/axios": {"version": "0.21.0"},
    "node_modules/foo": {"version": "1.0.0", "dependencies": {"semver": "^5.5.0"}},
    "node_modules/semver": {"version": "5.7.0"},
    "node_modules/express": {"version": "4.0.0", "dependencies": {"debug": "*"}},
    "node_modules/debug": {"version": "2.6.8"},
    "node_modules/mkdirp": {"version": "1.0.0", "dev": True, "dependencies": {"minimist": "^1.2.0"}},
    "node_modules/minimist": {"version": "1.2.0", "dev": True},
    "node_modules/left-pad": {"version": "1.3.0"}}}

FILES = {"package-lock.json": json.dumps(LOCK)}
RAWS = {"osv-scanner": json.dumps(OSV).encode()}
PLAN = {"semgrep": ("completed", 0), "osv-scanner": ("completed", 9), "gitleaks": ("completed", 0), "trivy": ("completed", 0)}
