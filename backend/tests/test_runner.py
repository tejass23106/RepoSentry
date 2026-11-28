import sys
import time

from app.scanners.base import run_bounded


def test_timeout_kills_process():
    t = time.monotonic()
    res = run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)
    assert res.timed_out and res.exit_code is None and time.monotonic() - t < 5


def test_output_is_bounded():
    res = run_bounded([sys.executable, "-c", "print('x' * 5_000_000)"], timeout=20, max_output=10_000)
    assert res.truncated and len(res.stdout) <= 10_000


def test_exit_code_and_stdout_captured():
    res = run_bounded([sys.executable, "-c", "print('hi'); raise SystemExit(3)"], timeout=10)
    assert res.exit_code == 3 and res.stdout.strip() == b"hi" and not res.timed_out


def test_shell_metacharacters_are_not_interpreted():
    res = run_bounded([sys.executable, "-c", "import sys; print(sys.argv[1])", "$(echo pwned); `id`"], timeout=10)
    assert res.stdout.strip() == b"$(echo pwned); `id`"


def test_scanners_run_with_a_minimal_environment_and_no_update_checks(tmp_path, monkeypatch):
    from app.core.config import settings
    from app.scanners.base import run_bounded
    monkeypatch.setattr(settings, "scanner_home", str(tmp_path / "home"))
    monkeypatch.setenv("SECRET_FROM_PARENT", "should-not-leak")
    res = run_bounded([sys.executable, "-c", "import os, json; print(json.dumps(dict(os.environ)))"], timeout=20)
    env = __import__("json").loads(res.stdout)
    assert "SECRET_FROM_PARENT" not in env and not any("TOKEN" in k or "PASSWORD" in k for k in env)
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0" and env["SEMGREP_SEND_METRICS"] == "off" and env["TRIVY_SKIP_VERSION_CHECK"] == "true"
    assert env["HOME"] == str(tmp_path / "home") and env["PATH"].startswith("/usr/local/bin")
