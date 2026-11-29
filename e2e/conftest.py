import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.request import HTTPCookieProcessor, Request, build_opener

import pytest
from playwright.sync_api import sync_playwright
from redis import Redis
from redis.exceptions import RedisError

ROOT = Path(__file__).resolve().parents[1]
AXE = ROOT / "frontend" / "node_modules" / "axe-core" / "axe.min.js"


@dataclass(frozen=True)
class TestStack:
    ui: str
    api_url: str
    database_path: Path


class E2EAPI:
    def __init__(self, api_url: str | None = None):
        self.api_url = api_url
        self.email = f"e2e-{uuid.uuid4().hex}@example.test"
        self.password = f"E2E-{secrets.token_urlsafe(24)}-7x"
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.cookie_jar))
        self.csrf_token: str | None = None
        self.session_cookie: http.cookiejar.Cookie | None = None

    def request(self, method: str, path: str, body=None):
        if self.api_url is None:
            raise RuntimeError("The E2E API client has no configured API URL.")
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if self.csrf_token and method.upper() not in ("GET", "HEAD", "OPTIONS"):
            headers["X-CSRF-Token"] = self.csrf_token
        request = Request(self.api_url + path, method=method, data=data, headers=headers)
        with self.opener.open(request, timeout=20) as response:
            raw = response.read()
        return json.loads(raw) if raw else None

    def register(self):
        result = self.request("POST", "/auth/register", {
            "email": self.email,
            "password": self.password,
        })
        self.csrf_token = result["csrf_token"]
        cookies = list(self.cookie_jar)
        if len(cookies) != 1:
            raise RuntimeError(f"Expected one E2E session cookie, received {len(cookies)}.")
        self.session_cookie = cookies[0]

    def browser_cookie(self) -> dict:
        if self.session_cookie is None:
            raise RuntimeError("The E2E account has not been registered.")
        cookie = self.session_cookie
        same_site = cookie.get_nonstandard_attr("SameSite", "Lax")
        return {
            "name": cookie.name,
            "value": cookie.value,
            "domain": "127.0.0.1",
            "path": cookie.path,
            "httpOnly": True,
            "secure": cookie.secure,
            "sameSite": same_site.capitalize(),
        }


def wait_http(url, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2):
                return
        except Exception:
            time.sleep(0.3)
    raise RuntimeError(f"{url} did not come up")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="session")
def stack():
    if not (ROOT / "frontend" / "dist" / "index.html").exists():
        npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
        subprocess.run([npm_cmd, "run", "build"], cwd=ROOT / "frontend", check=True, capture_output=True)

    temp_dir = Path(tempfile.mkdtemp(prefix="rs-e2e-"))
    redis_container = None
    api = None
    ui = None
    log = None
    api_port = free_port()
    ui_port = free_port()
    api_url = f"http://127.0.0.1:{api_port}/api/v1"
    ui_url = f"http://127.0.0.1:{ui_port}"
    try:
        redis_url = os.environ.get("RS_E2E_REDIS_URL") if os.environ.get("CI") == "true" else None
        if redis_url is None:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                redis_port = sock.getsockname()[1]
            redis_container = f"reposentry-e2e-redis-{uuid.uuid4().hex[:12]}"
            subprocess.run(
                [
                    "docker", "run", "--detach", "--rm", "--name", redis_container,
                    "--publish", f"127.0.0.1:{redis_port}:6379", "redis:7",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            redis_url = f"redis://127.0.0.1:{redis_port}/0"

        redis = Redis.from_url(redis_url, socket_connect_timeout=1, socket_timeout=1)
        deadline = time.time() + 30
        try:
            while True:
                try:
                    redis.ping()
                    break
                except RedisError:
                    if time.time() >= deadline:
                        raise RuntimeError("The E2E Redis service did not become ready.")
                    time.sleep(0.25)
        finally:
            redis.close()

        env = os.environ.copy()
        env["RS_E2E_TMP"] = str(temp_dir)
        env["RS_E2E_REDIS_URL"] = redis_url
        env["RS_E2E_API_PORT"] = str(api_port)
        frontend_env = os.environ.copy()
        frontend_env["VITE_API_PROXY"] = f"http://127.0.0.1:{api_port}"
        log = (temp_dir / "stack.log").open("w")
        api = subprocess.Popen(
            [sys.executable, "e2e/stack.py"], cwd=ROOT, stdout=log, stderr=log, env=env
        )
        node_cmd = shutil.which("node")
        if not node_cmd:
            raise RuntimeError("Node.js is required to run the E2E preview server.")
        ui = subprocess.Popen(
            [
                node_cmd, str(ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js"),
                "preview", "--port", str(ui_port), "--strictPort", "--host", "127.0.0.1",
            ],
            cwd=ROOT / "frontend", stdout=log, stderr=log, env=frontend_env,
        )
        wait_http(api_url + "/health")
        wait_http(ui_url + "/")
        yield TestStack(ui_url, api_url, temp_dir / "e2e.db")
    finally:
        for process in (ui, api):
            if process and process.poll() is None:
                process.terminate()
        for process in (ui, api):
            if process and process.poll() is None:
                try:
                    process.wait(10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        if log:
            log.close()
        if redis_container:
            subprocess.run(
                ["docker", "stop", redis_container],
                check=True,
                capture_output=True,
                text=True,
            )
        for attempt in range(5):
            try:
                shutil.rmtree(temp_dir)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.2)


@pytest.fixture(scope="session")
def api_auth(stack):
    session = E2EAPI(stack.api_url)
    session.register()
    return session


@pytest.fixture()
def disposable_auth(stack):
    session = E2EAPI(stack.api_url)
    session.register()
    return session


@pytest.fixture()
def anonymous_page(browser, stack):
    ctx = browser.new_context(
        viewport={"width": 1366, "height": 900}, accept_downloads=True, base_url=stack.ui
    )
    ctx.set_default_timeout(15000)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "Failed to load resource" not in m.text else None)
    yield pg
    ctx.close()
    assert not errors, f"browser errors: {errors}"


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture()
def page(browser, stack, api_auth):
    ctx = browser.new_context(
        viewport={"width": 1366, "height": 900}, accept_downloads=True, base_url=stack.ui
    )
    ctx.add_cookies([api_auth.browser_cookie()])
    ctx.set_default_timeout(15000)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "Failed to load resource" not in m.text else None)
    yield pg
    ctx.close()
    assert not errors, f"browser errors: {errors}"


def axe_violations(pg, levels=("serious", "critical")):
    """Run axe-core (WCAG 2.0/2.1/2.2 A and AA rules, including colour contrast) in the real page."""
    if not pg.evaluate("typeof window.axe !== 'undefined'"):
        pg.add_script_tag(path=str(AXE))
    res = pg.evaluate("""async () => (await axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}})).violations
        .map(v => ({id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.slice(0, 3).map(n => n.target.join(' ') + ' :: ' + (n.failureSummary||'').split('\\n').slice(0,3).join(' | '))}))""")
    return [v for v in res if v["impact"] in levels], res
