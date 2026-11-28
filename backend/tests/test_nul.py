"""PostgreSQL rejects NUL in text; SQLite does not. These assert the app never stores or searches with one,
so the bug is caught even when the suite runs on SQLite."""
import json

from tests import fixtures as fx
from tests.test_findings_api import API, scanned


def test_scanner_text_with_nul_bytes_is_stored_without_them(client, monkeypatch):
    evil = {"results": [{"check_id": "r\x00x", "path": "/ws/a\x00.py", "start": {"line": 1}, "end": {"line": 1},
                         "extra": {"message": "bad\x00 message", "severity": "ERROR", "lines": "co\x00de()", "metadata": {"note": "n\x00"}}}]}
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(evil).encode()})
    assert client.get(f"{API}/scans/{sid}").json()["state"] == "complete"  # the scan survives
    item = client.get(f"{API}/scans/{sid}/findings?category=sast").json()["items"][0]
    detail = client.get(f"{API}/findings/{item['id']}")
    assert "\\u0000" not in detail.text and item["title"] == "bad message" and item["file_path"] == "a.py"
    assert detail.json()["evidence"][0]["redacted_snippet"] == "code()"


def test_user_text_with_nul_is_cleaned_not_a_server_error(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    fid = client.get(f"{API}/scans/{sid}/findings").json()["items"][0]["id"]
    r = client.patch(f"{API}/findings/{fid}/triage", json={"status": "acknowledged", "note": "a\u0000b"})
    assert r.status_code == 200 and r.json()["triage_note"] == "ab"
    assert client.get(f"{API}/scans/{sid}/findings", params={"q": "lod\x00ash"}).status_code == 200
    assert client.get(f"{API}/scans/{sid}/findings", params={"package": "lod\x00ash"}).status_code == 200
    body = {"name": "Na\u0000me", "weights": {"impact": 1, "threat": 1, "context": 1, "evidence": 1},
            "effort_table": {"patch": 1, "minor": 2, "major": 5, "conflict": 8, "unknown": 3}}
    p = client.post(f"{API}/policies", json=body)
    assert p.status_code == 201 and p.json()["name"] == "Name"
