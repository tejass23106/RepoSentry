# Browser end-to-end tests

Real Chromium against the **built UI** and the **real API, database and scan pipeline**. Only the network and the
scanner binaries are replaced by fakes (`stack.py`), and scans run in a thread instead of an RQ worker. So these tests
check the application, not Semgrep/Trivy/OSV-Scanner, GitHub, or Docker.

```bash
pip install -r e2e/requirements.txt && playwright install chromium
(cd frontend && npm ci && npm run build)
python -m pytest e2e
```

| Area | What is checked |
|---|---|
| Journey | invalid then valid URL; scan to Complete; coverage table; findings filters survive reload; keyboard-opened drawer; triage persists |
| Planner and exports | budget validation; three-way comparison with honest solver wording; plan CSV; PDF/JSON/CSV/SARIF/SBOM downloads are valid and consistent (12 findings everywhere) |
| Graph | React Flow renders 19 nodes and edges, clicking an advisory opens its finding, list view and search |
| Policies | create a policy with exclusions and a consistent-only default, make it the default, run a plan under it, and see the exclusion explained; validation messages are announced |
| Cancel | cancel a running scan from the UI; it ends Cancelled and the project can scan again |
| Failure states | API offline shows an error with Retry |
| Keyboard | skip link first, visible focus outline, form submit with Enter |
| Narrow screens | no page-level sideways scroll on 6 pages at 375px; dependencies defaults to the list |
| Accessibility | axe-core (WCAG 2.0 to 2.2, A and AA, including colour contrast and target size) on 8 views plus 4 narrow views |

`screenshots/` holds renders from the last run. A manual screen-reader pass has **not** been done.
