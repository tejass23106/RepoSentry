"""Browser end-to-end tests: real Chromium, the built UI, the real API, database and pipeline (fake scanners)."""
import csv
import hashlib
import io
import json
import re
import sqlite3
import time
from pathlib import Path

import pytest
from playwright.sync_api import expect

from conftest import E2EAPI, axe_violations

SHOTS = Path(__file__).parent / "screenshots"


def api(auth, method, path, body=None):
    return auth.request(method, path, body)


def finished_scan(name, auth, state="complete"):
    pid = api(auth, "POST", "/projects", {"repository_url": f"https://github.com/acme/{name}"})["id"]
    sid = api(auth, "POST", f"/projects/{pid}/scans")["scan_id"]
    for _ in range(150):
        if api(auth, "GET", f"/scans/{sid}")["state"] == state:
            return sid
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


@pytest.fixture(scope="module")
def shared(stack, api_auth):
    return finished_scan("shared", api_auth)


def goto(page, path):
    page.goto(path)
    expect(page.locator("main")).to_be_visible()


# ---------------------------------------------------------------- core journeys
def test_invalid_then_valid_repository(page):
    goto(page, "/projects")
    box = page.get_by_label("Public GitHub repository URL")
    box.fill("http://github.com/acme/nope")
    page.get_by_role("button", name="Add repository").click()
    expect(page.get_by_role("alert")).to_contain_text("supported public GitHub HTTPS repository URL")
    box.fill("https://github.com/acme/e2e-valid")
    page.get_by_role("button", name="Add repository").click()
    expect(page.get_by_text("acme/e2e-valid", exact=True)).to_be_visible()
    expect(page.get_by_role("alert")).to_have_count(0)


def test_full_journey_scan_to_findings_to_triage(page, api_auth):
    goto(page, "/projects")
    page.get_by_label("Public GitHub repository URL").fill("https://github.com/acme/journey")
    page.get_by_role("button", name="Add repository").click()
    row = page.locator("tr", has_text="acme/journey")
    row.get_by_role("button", name="Run scan").click()
    row.get_by_role("link").click()
    expect(page).to_have_url(re.compile(r"/scans/[0-9a-f-]{36}$"))
    expect(page.get_by_text("Complete", exact=True).first).to_be_visible(timeout=30000)
    coverage = page.get_by_role("region", name="Scanner coverage") if False else page.locator("section", has_text="Scanner coverage")
    for tool in ("semgrep", "osv-scanner", "gitleaks", "trivy"):
        expect(coverage.get_by_text(tool, exact=True)).to_be_visible()
    expect(coverage.get_by_text("Completed", exact=True)).to_have_count(4)
    expect(page.get_by_text("Open findings")).to_be_visible()
    page.get_by_role("navigation", name="Scan sections").get_by_role("link", name="Findings").click()

    sid = re.search(r"/scans/([0-9a-f-]{36})", page.url).group(1)
    total = api(api_auth, "GET", f"/scans/{sid}/findings/summary")["total"]
    assert total == 12  # 9 dependency findings + 1 SAST + 1 secret + 1 IaC
    rows = page.locator("tbody tr")
    expect(rows).to_have_count(total)
    page.get_by_role("button", name=re.compile(r"^Critical \d+")).click()
    expect(page).to_have_url(re.compile(r"severity=critical"))
    n_crit = api(api_auth, "GET", f"/scans/{sid}/findings/summary")["by_severity"]["critical"]
    assert 0 < n_crit < total
    expect(rows).to_have_count(n_crit)
    page.reload()
    expect(page.get_by_role("button", name=re.compile(r"^Critical \d+"))).to_have_attribute("aria-pressed", "true")
    expect(rows).to_have_count(n_crit)
    page.get_by_role("button", name="Clear filters").click()
    expect(rows).to_have_count(total)

    title = page.get_by_role("button", name="GHSA-lod-0002 in lodash")  # keyboard: focus the real button, press Enter
    title.focus()
    page.keyboard.press("Enter")
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_text("Why this priority?")).to_be_visible()
    expect(dialog).to_contain_text("Listed as known exploited")
    expect(dialog).to_contain_text("lodash@4.17.15")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)

    title.click()
    dialog.get_by_label("Status").select_option("accepted_risk")
    dialog.get_by_label("Note").fill("tracked in JIRA-1")
    dialog.get_by_role("button", name="Save status").click()
    expect(dialog.get_by_text("Saved. Scanner output is unchanged.")).to_be_visible()
    page.get_by_role("button", name="Close").click()
    page.goto(page.url.split("?")[0] + "?status=accepted_risk")
    expect(page.locator("tbody tr")).to_have_count(1)
    expect(page.locator("tbody tr").first).to_contain_text("Accepted risk")


def test_keyboard_only_navigation_and_visible_focus(page):
    goto(page, "/projects")
    page.keyboard.press("Tab")
    assert "Skip to content" in page.evaluate("document.activeElement.textContent")
    page.keyboard.press("Tab")
    focused = page.evaluate("(() => { const s = getComputedStyle(document.activeElement); return [document.activeElement.textContent, s.outlineStyle, s.outlineWidth]; })()")
    assert ("Overview" in focused[0] or "Projects" in focused[0]) and focused[1] != "none" and focused[2] != "0px", focused
    page.get_by_label("Public GitHub repository URL").focus()
    page.keyboard.type("https://github.com/acme/keyboard-only")
    page.keyboard.press("Enter")
    expect(page.get_by_text("acme/keyboard-only", exact=True)).to_be_visible()


def test_api_offline_state_and_retry(page):
    page.route("**/api/v1/projects", lambda r: r.abort())
    page.goto("/projects")
    expect(page.get_by_role("alert").filter(has_text="Can't reach the RepoSentry API")).to_be_visible()
    page.unroute("**/api/v1/projects")
    page.get_by_role("button", name="Retry").click()
    expect(page.get_by_role("alert")).to_have_count(0)
    expect(page.get_by_role("heading", name="Projects")).to_be_visible()


def test_registration_login_and_logout(anonymous_page):
    account = E2EAPI()
    anonymous_page.goto("/")
    expect(anonymous_page.get_by_role("heading", name="Sign in to RepoSentry")).to_be_visible()
    anonymous_page.get_by_role("button", name="Create account").click()
    expect(anonymous_page.get_by_role("heading", name="Create your account")).to_be_visible()
    anonymous_page.get_by_label("Email").fill(account.email)
    anonymous_page.get_by_label("Password").fill(account.password)
    anonymous_page.get_by_role("button", name="Create account", exact=True).click()
    expect(anonymous_page.get_by_role("heading", name=re.compile("Know what to fix first"))).to_be_visible()

    anonymous_page.get_by_role("button", name="Sign out").click()
    expect(anonymous_page.get_by_role("heading", name="Sign in to RepoSentry")).to_be_visible()
    expect(anonymous_page.get_by_role("status")).to_contain_text("You have signed out.")
    anonymous_page.get_by_label("Email").fill(account.email)
    anonymous_page.get_by_label("Password").fill(account.password)
    anonymous_page.get_by_role("button", name="Sign in", exact=True).click()
    expect(anonymous_page.get_by_role("heading", name=re.compile("Know what to fix first"))).to_be_visible()

    anonymous_page.get_by_role("button", name="Sign out").click()
    expect(anonymous_page.get_by_role("heading", name="Sign in to RepoSentry")).to_be_visible()


def test_session_expiry_returns_to_login_with_notice(browser, stack, disposable_auth):
    context = browser.new_context(viewport={"width": 1366, "height": 900}, base_url=stack.ui)
    context.add_cookies([disposable_auth.browser_cookie()])
    page = context.new_page()
    page.set_default_timeout(15000)
    page.goto("/")
    expect(page.get_by_role("heading", name=re.compile("Know what to fix first"))).to_be_visible()

    token_hash = hashlib.sha256(disposable_auth.session_cookie.value.encode()).hexdigest()
    db = sqlite3.connect(stack.database_path)
    try:
        db.execute(
            "UPDATE auth_sessions SET expires_at = ? WHERE token_hash = ?",
            ("2000-01-01 00:00:00.000000", token_hash),
        )
        db.commit()
    finally:
        db.close()

    page.reload()
    expect(page.get_by_role("heading", name="Sign in to RepoSentry")).to_be_visible()
    expect(page.get_by_role("status")).to_contain_text("Your session has expired")
    context.close()


def test_auth_restore_offline_is_distinguished_from_signed_out(anonymous_page):
    anonymous_page.route("**/api/v1/auth/me", lambda route: route.abort())
    anonymous_page.goto("/")
    expect(anonymous_page.get_by_role("alert")).to_contain_text("Can't reach the RepoSentry API")
    expect(anonymous_page.get_by_role("heading", name="Unable to verify your session")).to_be_visible()
    anonymous_page.unroute("**/api/v1/auth/me")
    anonymous_page.get_by_role("button", name="Retry").click()
    expect(anonymous_page.get_by_role("heading", name="Sign in to RepoSentry")).to_be_visible()


# ---------------------------------------------------------------- planner, exports, graph
def test_planner_comparison_and_plan_export(page, shared):
    goto(page, f"/scans/{shared}/remediation")
    expect(page.get_by_role("cell", name=re.compile("Constraint-consistent")).first).to_be_visible()
    expect(page.get_by_text("1 finding(s) with no known fix")).to_be_visible()
    page.get_by_label("Effort budget (units)").fill("-1")
    page.get_by_role("button", name="Generate plans").click()
    expect(page.get_by_role("alert")).to_contain_text("whole number")
    page.get_by_label("Effort budget (units)").fill("4")
    page.get_by_role("button", name="Generate plans").click()
    table = page.get_by_role("table", name=re.compile("Plans for the same findings"))
    expect(table).to_be_visible()
    for name in ("Optimizer (CP-SAT)", "Greedy baseline", "Finding-by-finding baseline"):
        expect(table.get_by_text(name)).to_be_visible()
    expect(table.get_by_text("Optimal", exact=True)).to_have_count(1)
    expect(table.get_by_text("Heuristic (no optimality claim)")).to_have_count(2)
    assert "best" not in page.locator("main").inner_text().lower().replace("best risk per effort", "")
    page.get_by_role("button", name="Greedy baseline").click()
    with page.expect_download() as dl:
        page.get_by_role("link", name="CSV").click()
    text = Path(dl.value.path()).read_text()
    rows = list(csv.DictReader(io.StringIO(text)))
    assert rows and {r["plan_algorithm"] for r in rows} == {"greedy"} and all(int(r["budget"]) == 4 for r in rows)
    page.screenshot(path=str(SHOTS / "planner.png"), full_page=True)


def test_scan_exports_download_valid_files(page, shared):
    goto(page, f"/scans/{shared}")
    nav = page.get_by_role("navigation", name="Scan sections")
    data = {}
    for fmt in ("PDF", "JSON", "CSV", "SARIF", "SBOM"):
        with page.expect_download() as dl:
            nav.get_by_role("link", name=fmt, exact=True).click()
        data[fmt] = Path(dl.value.path()).read_bytes()
        assert dl.value.suggested_filename.endswith({"SBOM": ".cdx.json"}.get(fmt, "." + fmt.lower()))
    assert data["PDF"].startswith(b"%PDF") and len(data["PDF"]) > 3000
    j = json.loads(data["JSON"])
    assert j["scan"]["commit_sha"] == "e" * 40 and len(j["findings"]) == 12
    assert len(list(csv.DictReader(io.StringIO(data["CSV"].decode())))) == 12
    s = json.loads(data["SARIF"])
    assert s["version"] == "2.1.0" and sum(len(r["results"]) for r in s["runs"]) == 12
    b = json.loads(data["SBOM"])
    assert b["bomFormat"] == "CycloneDX" and len(b["components"]) == 10 and len(b["vulnerabilities"]) == 9


def test_dependency_graph_renders_and_syncs_with_findings(page, shared):
    goto(page, f"/scans/{shared}/dependencies")
    nodes = page.locator(".react-flow__node")
    expect(nodes.first).to_be_visible()
    assert nodes.count() == 19  # 10 packages + 9 advisories
    assert page.locator(".react-flow__edge").count() >= 10
    expect(page.locator("button.react-flow__controls-button").first).to_be_visible()
    expect(page.get_by_role("button", name="Graph")).to_have_attribute("aria-pressed", "true")
    page.screenshot(path=str(SHOTS / "dependency-graph.png"))
    page.locator(".react-flow__node", has_text="CVE-2021-23337").click()
    expect(page.get_by_role("dialog")).to_contain_text("GHSA-lod-0002 in lodash")
    page.get_by_role("button", name="Close").click()
    page.get_by_role("button", name="List").click()
    expect(page.locator("table tbody tr")).to_have_count(10)
    page.get_by_label("Search packages").fill("semver")
    expect(page.locator("table tbody tr")).to_have_count(2)  # semver and the package that requires it


# ---------------------------------------------------------------- policies
def test_policy_flow_changes_a_plan_and_is_reversible(page, shared, api_auth):
    default_id = next(p["id"] for p in api(api_auth, "GET", "/policies") if p["name"] == "Default")
    try:
        goto(page, "/settings")
        table = page.get_by_role("table", name="Saved policies")
        expect(table.get_by_text("Default", exact=True).first).to_be_visible()
        page.get_by_label("Name", exact=True).fill("e2e strict")
        page.get_by_label("Patch", exact=False).first.fill("2")
        page.get_by_label("Excluded packages (one per line)").fill("lodash")
        page.get_by_label("Only include constraint-consistent updates").check()
        page.get_by_role("button", name="Save policy").click()
        expect(page.get_by_role("status")).to_contain_text('Saved policy "e2e strict".')
        row = table.locator("tr", has_text="e2e strict")
        expect(row).to_contain_text("lodash")
        row.get_by_role("button", name="Make e2e strict the default").click()
        expect(row.get_by_text("Default", exact=True)).to_be_visible()

        goto(page, f"/scans/{shared}/remediation")
        expect(page.get_by_label("Policy")).to_have_value("")  # defaults to the scan's own policy (reproducible)
        page.get_by_label("Policy").select_option(label="e2e strict (default)")
        page.get_by_label("Effort budget (units)").fill("20")
        page.get_by_role("button", name="Generate plans").click()
        expect(page.get_by_text("Plan comparison")).to_be_visible()
        plan = page.locator("section", has_text="Optimizer (CP-SAT):")
        expect(plan).to_be_visible()
        assert "lodash" not in plan.locator("ol").inner_text()  # the excluded package is never proposed
        expect(plan.get_by_text("excluded by policy 'e2e strict'").first).to_be_visible()
        expect(plan.get_by_text("Conflict", exact=True)).to_have_count(0)  # consistent-only came from the policy
    finally:
        api(api_auth, "POST", f"/policies/{default_id}/default")
        for p in api(api_auth, "GET", "/policies"):
            if p["name"] == "e2e strict":
                api(api_auth, "DELETE", f"/policies/{p['id']}")


def test_settings_validation_messages_are_announced(page):
    goto(page, "/settings")
    page.get_by_label("Name", exact=True).fill("bad")
    page.get_by_label("Impact", exact=False).first.fill("-3")
    page.get_by_role("button", name="Save policy").click()
    expect(page.get_by_role("alert")).to_contain_text("Weights must be numbers")


# ---------------------------------------------------------------- cancel
def test_cancel_a_running_scan(page, api_auth):
    pid = api(api_auth, "POST", "/projects", {"repository_url": "https://github.com/acme/slow-cancel"})["id"]
    sid = api(api_auth, "POST", f"/projects/{pid}/scans")["scan_id"]
    goto(page, f"/scans/{sid}")
    expect(page.get_by_text("Running", exact=True).first).to_be_visible(timeout=15000)
    page.get_by_role("button", name="Cancel scan").click()
    expect(page.get_by_text("Cancelled", exact=True).first).to_be_visible(timeout=20000)
    expect(page.get_by_text("This scan was cancelled. No findings were produced")).to_be_visible()
    expect(page.get_by_role("button", name="Cancel scan")).to_have_count(0)
    goto(page, "/projects")
    expect(page.locator("tr", has_text="acme/slow-cancel").get_by_text("Cancelled", exact=True)).to_be_visible()
    row = page.locator("tr", has_text="acme/slow-cancel")
    with page.expect_response(
        lambda response: response.request.method == "POST"
        and response.url.endswith(f"/projects/{pid}/scans")
    ) as response:
        row.get_by_role("button", name="Run scan").click()
    second_scan_id = response.value.json()["scan_id"]
    goto(page, f"/scans/{second_scan_id}")
    expect(page.get_by_text("Running", exact=True).first).to_be_visible(timeout=15000)
    page.get_by_role("button", name="Cancel scan").click()
    expect(page.get_by_text("Cancelled", exact=True).first).to_be_visible(timeout=20000)
    state = api(api_auth, "GET", f"/scans/{sid}")
    assert state["state"] == "cancelled" and state["error_code"] == "CANCELLED"


# ---------------------------------------------------------------- narrow screens
@pytest.mark.parametrize("path", ["/projects", "/settings", "{scan}", "{scan}/findings", "{scan}/remediation", "{scan}/dependencies"])
def test_narrow_viewport_has_no_page_level_horizontal_scroll(browser, stack, shared, api_auth, path):
    ctx = browser.new_context(viewport={"width": 375, "height": 800}, base_url=stack.ui)
    ctx.add_cookies([api_auth.browser_cookie()])
    pg = ctx.new_page()
    pg.goto(path.format(scan=f"/scans/{shared}"))
    expect(pg.locator("main")).to_be_visible()
    pg.wait_for_timeout(500)
    width = pg.evaluate("[document.documentElement.scrollWidth, window.innerWidth]")
    assert width[0] <= width[1] + 1, f"{path}: page scrolls sideways {width}"
    if path.endswith("dependencies"):
        expect(pg.get_by_role("button", name="List")).to_have_attribute("aria-pressed", "true")
        expect(pg.locator(".react-flow")).to_have_count(0)
    pg.screenshot(path=str(SHOTS / ("narrow-" + re.sub(r"\W+", "-", path.replace("{scan}", "scan").strip("/")) + ".png")))
    ctx.close()


# ---------------------------------------------------------------- accessibility (axe-core in the real browser)
FAILURES = []


def check(pg, label, levels=("serious", "critical")):
    """Record violations; the test fails at the end with every page's list, so one run shows everything to fix."""
    bad, everything = axe_violations(pg, levels)
    if bad:
        FAILURES.append((label, bad))
    return everything


def report():
    out = [f"{label}: " + "; ".join(f"{v['id']} ({v['impact']}) x{len(v['nodes'])} e.g. {v['nodes'][0][:160]}" for v in bad) for label, bad in FAILURES]
    FAILURES.clear()
    assert not out, "\n" + "\n".join(out)


def test_axe_core_pages_have_no_serious_violations(page, shared):
    seen = {}
    goto(page, "/projects")
    seen["projects"] = check(page, "projects")
    goto(page, "/settings")
    expect(page.get_by_role("table", name="Saved policies")).to_be_visible()
    page.get_by_role("button", name="Save policy").click()  # empty name: the error state is part of the scan
    seen["settings"] = check(page, "settings")
    page.screenshot(path=str(SHOTS / "settings.png"), full_page=True)
    goto(page, f"/scans/{shared}")
    expect(page.get_by_role("link", name=re.compile("Open findings"))).to_be_visible()
    seen["scan"] = check(page, "scan")
    goto(page, f"/scans/{shared}/findings")
    expect(page.locator("tbody tr").first).to_be_visible()
    seen["findings"] = check(page, "findings")
    page.get_by_role("button", name="GHSA-lod-0002 in lodash").click()
    expect(page.get_by_role("dialog").get_by_text("Why this priority?")).to_be_visible()
    seen["drawer"] = check(page, "finding drawer")
    page.get_by_role("button", name="Close").click()
    goto(page, f"/scans/{shared}/remediation")
    page.get_by_role("button", name="Generate plans").click()
    expect(page.get_by_text("Plan comparison")).to_be_visible()
    seen["planner"] = check(page, "planner")
    goto(page, f"/scans/{shared}/dependencies")
    expect(page.locator(".react-flow__node").first).to_be_visible()
    seen["graph"] = check(page, "dependency graph")
    page.get_by_role("button", name="List").click()
    seen["dependency list"] = check(page, "dependency list")
    (SHOTS / "axe-summary.json").write_text(json.dumps({k: [{"id": v["id"], "impact": v["impact"]} for v in vs] for k, vs in seen.items()}, indent=1))
    report()


def test_axe_core_on_a_narrow_screen(browser, stack, shared, api_auth):
    ctx = browser.new_context(viewport={"width": 375, "height": 800}, base_url=stack.ui)
    ctx.add_cookies([api_auth.browser_cookie()])
    pg = ctx.new_page()
    for path in ("/projects", "/settings", f"/scans/{shared}/findings", f"/scans/{shared}/dependencies"):
        pg.goto(path)
        expect(pg.locator("main")).to_be_visible()
        pg.wait_for_timeout(400)
        check(pg, f"narrow {path}")
    ctx.close()
    report()
