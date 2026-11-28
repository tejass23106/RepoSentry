#!/usr/bin/env python3
"""Scan a real public repository through a RUNNING RepoSentry (your docker compose stack) and report what happened.

    python scripts/smoke_scan.py octocat/Hello-World
    python scripts/smoke_scan.py axios/axios --api http://localhost:8000 --expect partial

It prints the stage timeline, each scanner's state/version/duration, finding counts and the top findings, then downloads every
export format. Exit code 0 means the scan reached the state you expected and every export was valid; 1 otherwise.
Only the standard library is used."""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="owner/name of a PUBLIC GitHub repository")
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--expect", choices=["complete", "partial", "any"], default="any")
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    api = a.api.rstrip("/") + "/api/v1"

    def call(method, path, body=None, raw=False):
        req = urllib.request.Request(api + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
        except urllib.error.HTTPError as e:
            msg = json.loads(e.read() or b"{}").get("error", {})
            raise SystemExit(f"API error {e.code} on {method} {path}: {msg.get('code')} {msg.get('message')}")
        except urllib.error.URLError as e:
            raise SystemExit(f"Cannot reach {a.api}: {e.reason}. Is the stack running (docker compose up)?")
        return data if raw else json.loads(data or b"null")

    ready = call("GET", "/health/ready")
    print("readiness:", ready["status"], ready["components"])
    url = f"https://github.com/{a.repo}"
    projects = {p["repository_url"]: p for p in call("GET", "/projects")}
    pid = projects[url]["id"] if url in projects else call("POST", "/projects", {"repository_url": url})["id"]
    sid = call("POST", f"/projects/{pid}/scans")["scan_id"]
    start, last = time.time(), None
    while True:
        s = call("GET", f"/scans/{sid}")
        if (s["state"], s["stage"]) != last:
            last = (s["state"], s["stage"])
            print(f"  [{time.time() - start:6.1f}s] {s['state']:9s} {s['stage']}")
        if s["state"] in ("complete", "partial", "failed", "cancelled"):
            break
        if time.time() - start > a.timeout:
            print(f"Gave up after {a.timeout}s. Is the worker running? (docker compose logs worker)")
            return 1
        time.sleep(1)
    print(f"\n{a.repo}: {s['state'].upper()}  commit {str(s['commit_sha'])[:10]}  branch {s['branch']}  {s['error_code'] or ''} {s['sanitized_error'] or ''}")
    for t in s["tools"]:
        note = f"  <- {t['sanitized_error']}" if t["sanitized_error"] else ""
        print(f"   {t['tool_name']:12s} {t['status']:10s} raw findings={t['finding_count']!s:5s} {t['duration_ms']!s:>6s} ms  {t['tool_version'] or 'version unknown'}{note}")
    feeds = s["feed_info"]
    print("   threat feeds:", {k: v.get("status") for k, v in feeds.items()} or "not needed")
    page = call("GET", "/scans/%s/findings?limit=10" % sid)
    print(f"   findings (deduplicated): {page['total']}")
    for i in page["items"]:
        where = i["package_name"] and f"{i['package_name']}@{i['installed_version']}" or f"{i['file_path'] or ''}:{i['line_start'] or ''}"
        print(f"     {i['display_id']} {i['score_band'] or '':8s} {i['score'] if i['score'] is not None else 'N/A':>5} {i['severity']:8s} {i['title'][:55]:55s} {where}")
    ok = True
    for fmt in ("json", "csv", "sarif", "sbom", "pdf"):
        body = call("GET", f"/scans/{sid}/export?format={fmt}", raw=True)
        good = body.startswith(b"%PDF") if fmt == "pdf" else (len(body) > 0 if fmt == "csv" else bool(json.loads(body)))
        ok &= good
        print(f"   export {fmt:5s} {len(body):8d} bytes  {'OK' if good else 'INVALID'}")
    if s["state"] in ("complete", "partial"):
        plans = call("POST", f"/scans/{sid}/remediation-plans", {"budget": 8})["plans"]
        print("   plans @ budget 8:", ", ".join(f"{p['algorithm']}={p['solver_status']} ({p['action_count']} updates, {p['findings_covered']}/{p['findings_total']} findings)" for p in plans))
    expected = a.expect == "any" and s["state"] in ("complete", "partial") or s["state"] == a.expect
    print("\nRESULT:", "OK" if expected and ok else "NOT AS EXPECTED")
    return 0 if expected and ok else 1


if __name__ == "__main__":
    sys.exit(main())
