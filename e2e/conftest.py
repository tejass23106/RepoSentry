import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
UI = "http://127.0.0.1:4173"
AXE = ROOT / "frontend" / "node_modules" / "axe-core" / "axe.min.js"


def wait_http(url, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except Exception:
            time.sleep(0.3)
    raise RuntimeError(f"{url} did not come up")


@pytest.fixture(scope="session")
def stack():
    npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
    npx_cmd = "npx.cmd" if sys.platform == "win32" else "npx"
    if not (ROOT / "frontend" / "dist" / "index.html").exists():
        subprocess.run([npm_cmd, "run", "build"], cwd=ROOT / "frontend", check=True, capture_output=True)
    log = open(ROOT / "e2e" / "stack.log", "w")
    api = subprocess.Popen([sys.executable, "e2e/stack.py"], cwd=ROOT, stdout=log, stderr=log)
    ui = subprocess.Popen([npx_cmd, "vite", "preview", "--port", "4173", "--strictPort", "--host", "127.0.0.1"], cwd=ROOT / "frontend", stdout=log, stderr=log)
    try:
        wait_http("http://127.0.0.1:8000/api/v1/health")
        wait_http(UI + "/")
        yield UI
    finally:
        for p in (ui, api):
            p.terminate()
        for p in (ui, api):
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture()
def page(browser, stack):
    ctx = browser.new_context(viewport={"width": 1366, "height": 900}, accept_downloads=True)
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
