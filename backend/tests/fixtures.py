import json

ROOT = "/ws"


def osv_vuln(vid, aliases, summary, vector, fixed, label="HIGH", pkg="lodash"):
    return {"id": vid, "aliases": aliases, "summary": summary, "details": f"{summary} (details)",
            "severity": [{"type": "CVSS_V3", "score": vector}],
            "affected": [{"package": {"name": pkg, "ecosystem": "npm"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
            "database_specific": {"severity": label, "cwe_ids": ["CWE-1321"]},
            "references": [{"type": "ADVISORY", "url": f"https://github.com/advisories/{vid}"}]}


OSV = {"results": [{"source": {"path": f"{ROOT}/package-lock.json", "type": "lockfile"}, "packages": [
    {"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}, "vulnerabilities": [
        osv_vuln("GHSA-p6mc-m468-83gw", ["CVE-2020-8203"], "Prototype Pollution in lodash",
                 "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", "4.17.19"),
        osv_vuln("GHSA-35jh-r3h4-6jhm", ["CVE-2021-23337"], "Command Injection in lodash",
                 "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "4.17.21"),
        osv_vuln("OSV-2020-1", ["CVE-2020-8203"], "Prototype Pollution in lodash (duplicate id)",
                 "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", "4.17.19"),
    ]}]}]}

SEMGREP = {"results": [{"check_id": "python.lang.security.audit.eval-detected", "path": f"{ROOT}/app.py",
                        "start": {"line": 3}, "end": {"line": 3},
                        "extra": {"message": "Detected use of eval(). This is dangerous.", "severity": "WARNING",
                                  "lines": "eval(user_input)",
                                  "metadata": {"cwe": ["CWE-95: Eval Injection"], "confidence": "HIGH",
                                               "references": ["https://owasp.org/eval"]}}}]}

GITLEAKS = [{"RuleID": "github-pat", "Description": "GitHub Personal Access Token", "File": f"{ROOT}/deploy.py",
             "StartLine": 1, "EndLine": 1, "Secret": "[REDACTED]", "Match": "[REDACTED]",
             "Fingerprint": "abc123:deploy.py:github-pat:1", "Commit": "abc123", "Author": "Dev",
             "Email": "dev@example.com", "Message": "add deploy"}]

TRIVY = {"Results": [{"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": [
    {"ID": "DS002", "AVDID": "AVD-DS-0002", "Title": "Image user should not be 'root'",
     "Description": "Running as root is risky.", "Message": "Specify USER", "Severity": "HIGH", "Status": "FAIL",
     "PrimaryURL": "https://avd.aquasec.com/misconfig/ds002", "Resolution": "Add a USER instruction",
     "CauseMetadata": {"StartLine": 2, "EndLine": 2, "Code": {"Lines": [{"Number": 2, "Content": "USER root"}]}}},
    {"ID": "DS999", "AVDID": "AVD-DS-0999", "Title": "Passing check", "Severity": "LOW", "Status": "PASS"}]}]}


def raws():
    return {"osv-scanner": json.dumps(OSV).encode(), "semgrep": json.dumps(SEMGREP).encode(),
            "gitleaks": json.dumps(GITLEAKS).encode(), "trivy": json.dumps(TRIVY).encode()}


KEV_JSON = json.dumps({"title": "CISA KEV", "catalogVersion": "2026.11.10", "dateReleased": "2026-11-10T15:00:00Z",
                       "count": 1, "vulnerabilities": [{"cveID": "CVE-2021-23337", "dateAdded": "2024-01-02"}]}).encode()


def epss_json(rows):
    return json.dumps({"status": "OK", "data": [
        {"cve": c, "epss": str(p), "percentile": "0.9", "date": "2026-11-14"} for c, p in rows]}).encode()
