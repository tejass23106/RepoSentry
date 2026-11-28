# Acceptance status against PRD section 21

"Verified" means shown by a test or a real run in the build environment. Nothing here was run in your Docker stack.

| # | Criterion | Status | Evidence / gap |
|---|---|---|---|
| 1 | Public repo submitted and pinned to an exact SHA | Met | Tests; real `git ls-remote` + clone of a public repo |
| 2 | All four scanner adapters run in an isolated worker, each with its own status | **Partly** | Run for real in a separate RQ worker process: **Gitleaks 8.21.2, Semgrep 1.186.0 (local rules) and OSV-Scanner 2.0.0** (the OSV vulnerability lookup could not run: no access to api.osv.dev). **Trivy never run.** The worker Docker image, its read-only/no-capabilities hardening and network isolation are **not run** |
| 3 | One scanner can fail without losing the others; UI shows Partial and missing coverage | Met (API) | Backend tests. The Partial banner is covered by a component test but not by a browser test (the e2e fakes always succeed) |
| 4 | Fixture findings normalize to the schema with provenance | Met | Real Gitleaks output; Semgrep/OSV/Trivy on hand-written fixtures modelled on their docs |
| 5 | Secrets redacted from evidence, logs and exports | Met | Tests across artifacts, API, JSON/CSV/SARIF, logs; real Gitleaks token never appears |
| 6 | EPSS and KEV show separate meanings, dates, missing states | Met | Tests; **live feed download never run** (no access from the build sandbox) |
| 7 | Every score has model version, inputs, explanation, missing-context flags | Met | Stored per finding; export alone reproduces every score (tested) |
| 8 | A controlled fixture shows one bundle covering several findings | Met | lodash update resolves two advisories |
| 9 | Optimizer and greedy run on identical data and are exportable | Met | `algorithm=all`; plan export JSON/CSV |
| 10 | Compatibility statuses never claim build/test success | Met | Tested on every label |
| 11 | Core UI works by keyboard and narrow viewport; severity not colour-only | Met (automated) | Real Chromium: keyboard journey, visible focus, no sideways page scroll at 375px, **axe-core WCAG 2.0 to 2.2 A/AA incl. contrast and target size: zero violations at any severity on 8 views + 4 narrow views** (it found a too-small-link violation and a broken list role, both fixed). **A manual screen-reader pass is not done.** |
| 12 | Deleting a project removes scans, artifacts, workspaces | Met | Tests (rows, artifacts, graph, plans) |
| 13 | Unit, integration, e2e and security tests pass in CI | **Partly** | 337 backend tests pass on SQLite **and on a real PostgreSQL 16**, plus 74 UI + 18 browser e2e tests (e2e repeatedly); `ci.yml` (with an e2e job) is written but **never run** in CI |
| 14 | README documents setup, licenses/versions, limits, safe-use boundary, reproduction | **Partly** | See README. Verify each scanner's licence yourself before distributing (notably the Semgrep registry rules). `docs/sbom.cdx.json` is an SBOM of RepoSentry's own dependencies (no vulnerability data: that scan needs internet access) |

## PRD items not built
Private repos (FR-025, P1: needs a GitHub App/OAuth registration that cannot be tested here), PR assistance (FR-026, P2),
constraint evaluation outside npm, Python lockfiles beyond pinned `requirements.txt`, re-scoring an existing scan under new
weights (weights apply to scans made after a policy becomes the default; `research/evaluate.py` does offline ablations), a
manual screen-reader pass. Built since the first version: scan cancellation (FR-023), PDF report, saved policies (FR-024),
"possibly related" marking, SBOMs (per scan and of RepoSentry itself), Playwright end-to-end tests, axe accessibility scan.

## Deviations from the PRD's suggested stack
No shadcn/ui, TanStack Table or Lucide (plain Tailwind components and tables; TanStack Query and React Flow are used).
Remediation plans are generated synchronously (time-bounded) instead of as a 202 job. Alembic migrations are in batch mode.
