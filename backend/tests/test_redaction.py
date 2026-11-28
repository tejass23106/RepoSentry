import json

from app.services.redaction import REDACTED, scrub_artifact, scrub_text

AWS = "AKIAIOSFODNN7EXAMPLE"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def test_token_patterns():
    out = scrub_text(f"key {AWS} and {GH}")
    assert AWS not in out and GH not in out and REDACTED in out


def test_key_value_keeps_key_hides_value():
    out = scrub_text('password = "hunter2hunter2"  api_key: abcdef123456')
    assert "hunter2hunter2" not in out and "abcdef123456" not in out and "password" in out


def test_private_key_block():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----"
    assert "MIIEow" not in scrub_text(f"x {pem} y")


def test_gitleaks_structured_redaction_keeps_fingerprint():
    raw = json.dumps([{"RuleID": "aws", "File": "a.py", "StartLine": 3, "Secret": AWS,
                       "Match": f"key={AWS}", "Line": f"key={AWS}", "Fingerprint": "a.py:aws:3"}]).encode()
    out = scrub_artifact("gitleaks", raw).decode()
    assert AWS not in out and "a.py:aws:3" in out and "aws" in out


def test_other_tools_get_pattern_scrub():
    raw = json.dumps({"results": [{"extra": {"lines": f'token = "{GH}"'}}]}).encode()
    assert GH.encode() not in scrub_artifact("semgrep", raw)
