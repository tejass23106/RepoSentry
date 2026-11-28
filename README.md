# RepoSentry

Dependency-aware repository security analysis and risk-optimized remediation planning.
Built from `RepoSentry_Product_Requirements_Document_v1_0`. Defensive tool: it never executes repository code.

## Run it

```bash
docker compose up --build
```
- UI: http://localhost:5173  - API docs: http://localhost:8000/docs  - Health: http://localhost:8000/api/v1/health

Run tests without Docker:
```bash
cd backend && pip install -r requirements.txt && python -m pytest -q
cd frontend && npm install && npm run build
```

## Build stages

| Stage | Scope (PRD ref) | Status |
|---|---|---|
| 1 | Skeleton, URL validation, projects, scan jobs, commit pinning, error envelope, UI shell (FR-001..003, SEC-01..03) | **Done** |
| 2 | Alembic, disposable clone, 4 scanner adapters, partial-scan handling, redacted artifacts, retention cleanup (FR-004..006, FR-022, SEC-04..07, SEC-10) | **Done** |
| 3 | Normalization, dedup, EPSS/KEV feeds, risk engine, findings table + detail, local triage (FR-007..013) | **Done** |
| 4 | Dependency graph, remediation candidates + compatibility labels, CP-SAT optimizer, greedy and finding-by-finding baselines (FR-014..019, backend/API) | **Done** |
| 5 | Planner and dependency-graph UI, exports JSON/CSV/SARIF, hardening, research harness (FR-020, FR-021, SEC-*, section 18) | **Done** |
| 6 | Gaps: scan cancellation (FR-023), PDF report, browser e2e tests, axe accessibility scan | **Done** |
| 7 | Gaps: saved policies (FR-024), "possibly related" marking, SBOMs | **Done** |
| 8 | Verification against real infrastructure (PostgreSQL, Redis + RQ worker, GitHub, real scanners) and fixes it exposed | **Done** |

## Stage 8 notes: checked against real infrastructure
Everything before this used SQLite and fakes. In the build sandbox I installed **PostgreSQL 16 and Redis**, ran the API and a **separate `rq worker scans` process** (the same commands as `docker-compose.yml`), and scanned real public repositories from GitHub with the real scanners that could run.

| Check | Result |
|---|---|
| All 6 migrations on PostgreSQL 16: upgrade, no drift, downgrade to base, upgrade | Verified |
| Full backend suite on PostgreSQL (`RS_TEST_DATABASE_URL=postgresql+psycopg://...`) | 337 pass (after the fix below) |
| API, Redis queue, worker process, database, exports for a real scan | Verified on 3 repositories (`octocat/Hello-World`, `jashkenas/underscore`, `axios/axios`); clone deleted afterwards, no errors in the API log |
| Real `git ls-remote` + shallow clone + pinned commit | Verified |
| Real **Gitleaks 8.21.2** | Found a real committed private key in axios's test fixtures; the key material is absent from the artifact, the database, evidence and metadata |
| Real **Semgrep 1.186** | With local rules: 2 findings normalized correctly. Real output has `"requires login"` instead of code lines (handled). **With its default registry pack it hangs when offline** until the scan time limit |
| Real **OSV-Scanner 2.0.0** | No lockfile: exit 128, recorded as *skipped* (as designed). With lockfiles it needs `api.osv.dev`, which the sandbox cannot reach, so it failed; **no real vulnerability result was ever produced** |
| Real lockfiles | `underscore` (894 packages) and `axios` (972) parsed; CycloneDX SBOMs generated |
| Trivy | Not installed; recorded as failed (not installed) so the scan is Partial |

**Bugs this exposed (all fixed, with tests):** PostgreSQL rejects NUL (`\x00`) in text while SQLite accepts it, so a scanner message containing one would have failed the whole scan (now stripped everywhere untrusted text enters the database, including notes, search and policy names); `semgrep --version` hung without `SEMGREP_ENABLE_VERSION_CHECK=0`, leaving the version blank (the scanner environment now disables update checks and telemetry); a second SQLite-only migration default.

**New:** `RS_SEMGREP_CONFIG` (a local rules path for offline use or your own ruleset); scanner failures and timeouts now say what the tool probably needs (for example internet access for OSV-Scanner); `scripts/smoke_scan.py` scans a real repo through a running stack and prints stages, per-scanner state/version/duration, findings, every export and a plan:

```bash
docker compose up --build
python scripts/smoke_scan.py octocat/Hello-World          # a tiny repo, about 20 s
python scripts/smoke_scan.py axios/axios --expect partial # real lockfile and history
```

### Still never run
The Docker images and compose stack (including the worker's read-only filesystem and dropped capabilities), Trivy, OSV vulnerability results (so the optimizer has only ever seen fixture advisories and no real ones), live EPSS/KEV, Semgrep's registry rules, a CI run, and a manual screen-reader pass.

## Stage 7 notes (more gaps closed)
- **Saved policies (FR-024):** Settings page and `/api/v1/policies` (create, edit, delete, make default; at most 50; exactly one default; the default cannot be deleted). A policy holds risk weights (relative; stored as fractions of 1), effort units per update class (1 to 50), excluded packages (case-insensitive) and a consistent-only switch. **Scoring weights apply to scans created after the policy becomes the default**, and every scan keeps a snapshot of the policy it used, so old results never change and exports/plans name it. **Effort classes, exclusions and consistent-only apply when a plan is generated**: by default a plan uses the scan's own snapshot (reproducible), or you pick another policy in the planner. There is no re-scoring of existing scans.
- **"Possibly related" (PRD 10.4):** findings are never merged on a guess. Three rules add a hint: nearby lines of one file with the same rule or weakness (CWE); the same secret rule in one file across lines or commits; the same advisory on another version of a package. At most 10 links per finding; shown in the finding drawer with the reason and a link.
- **SBOMs:** `GET /scans/{id}/export?format=sbom` gives a CycloneDX 1.5 document for a scanned project (components, dependency graph, vulnerabilities with CVSS and fix recommendation) and says plainly what it could and could not see. `python scripts/make_sbom.py` writes `docs/sbom.cdx.json` for RepoSentry's own 300 dependencies (no vulnerability data).
- **A parser bug found by real data:** the lockfile parser ignored npm *peer* dependencies, which npm 7+ installs automatically, so 8 of this project's own real packages looked unreachable and peer-range constraints were invisible to the compatibility labels. Fixed; a test now parses this repository's real `package-lock.json` and requires zero unreachable packages.
- **Migrations:** 0006 (policies, scan policy snapshot, plan-action effort). The same SQLite-only boolean default slipped into a generated migration twice, so a test now renders the whole chain as PostgreSQL SQL and fails on it, and checks upgrade, no drift, downgrade to base and upgrade again.
- **Found by the browser scan:** an `alert` role on a `<ul>` broke its list semantics for screen readers (fixed).

### Verified vs not verified (Stage 7)
| Item | Status |
|---|---|
| 333 backend tests (policies, related findings, SBOM, real-lockfile parse, migrations) | Pass |
| 74 UI tests | Pass |
| 18 browser e2e tests in real Chromium, repeated | Pass |
| axe-core, 8 views + 4 narrow views | 0 violations at any severity |
| SBOM validated against the CycloneDX JSON schema | **Not done** (no schema offline); structure and reference integrity are tested |
| Migrations on a real PostgreSQL | **Not run** (SQL rendered and inspected only) |
| Docker stack, CI run, real Semgrep/Trivy output, live EPSS/KEV, the real-repository study, screen-reader pass | **Not run / not done** |

## Stage 6 notes (gaps closed)
- **Cancellation (FR-023):** `POST /scans/{id}/cancel`, and a Cancel button on the scan page. A queued scan stops immediately (the worker later skips it). A running scan stops at the next safe point: between scanners, between stages, or **during** a scanner or the clone, where the whole process group is killed within about a second. A cancelled scan keeps its tool records but produces **no findings** (they would be incomplete), removes its clone, and no longer blocks the project. Cancelling after a scan finished returns 409; a cancel that arrives just after the last safe point can still let the scan complete.
- **PDF report:** `GET /scans/{id}/export?format=pdf`. Cover details (repo, full commit, scanner versions, feed dates, model, generated time), an advisory notice, a Partial/cancelled warning when it applies, scanner coverage, summary counts, the top 40 findings, detail with the score rationale for the top 15, candidate updates and the latest plan per algorithm (solver status in words), and limitations. Stored text is escaped (markup in a finding title prints literally); characters outside Latin-1 print as `?`, so JSON/CSV/SARIF stay the complete record. Large scans are capped, not truncated silently: the page says "showing 40 of N".
- **Browser tests:** `e2e/` (see its README). Writing them paid off: the graph, first rendered in a real browser, was tangled (edges looped back) and is now laid out left to right with columns ordered by their parents; axe found a WCAG 2.2 target-size violation on the planner's small links (fixed).
- **Smaller changes:** greedy plan reasons say "Highest risk per effort" (never "best"); SAST/IaC labels; file-based SQLite uses a normal pool with WAL (only the e2e stack and tests use it).
- **Migration 0005** adds `scans.cancel_requested` with a proper boolean default (checked as PostgreSQL SQL; I fixed a SQLite-only default in the generated file).

### Verified vs not verified (Stage 6)
| Item | Status |
|---|---|
| 286 backend tests (incl. process-kill on cancel, children killed, PDF content, secrets and markup in PDFs) | Pass |
| 59 UI tests | Pass |
| 15 browser e2e tests in real Chromium, run twice | Pass |
| axe-core on 7 views + 3 narrow views | 0 violations at any severity |
| Whole migration chain rendered as PostgreSQL DDL | Looks right; **never run against a real PostgreSQL** |
| Docker images, compose stack, CI run, real Semgrep/Trivy output, live EPSS/KEV, the real-repository study | **Not run** |
| Manual screen-reader pass | **Not done** |

## Stage 5 notes
- **Exports:** `GET /scans/{id}/export?format=json|csv|sarif` and `GET /remediation-plans/{id}/export?format=json|csv`. JSON is a reproducibility bundle (commit, tool versions and status, feed snapshots, model version, every finding with its score inputs, update candidates, limitations); the export alone reproduces every score (tested). CSV neutralises spreadsheet formulas. SARIF 2.1.0 has one run per scanner with rules, relative locations, rank, fingerprints, VCS provenance, and suppressions for accepted-risk/false-positive findings. Nothing in an export is new data: it was redacted before it was stored.
- **UI:** remediation planner (candidates, budget with the "relative units" explanation, three-way comparison, per-action reasons, exclusions with reasons, solver status in words, plan export) and a dependency page (React Flow graph with a list that has the same information; the list is the default on narrow screens). Solver wording never says "best": only a proven `OPTIMAL` status reads "Optimal".
- **Hardening:** security headers on every response; one active scan per project and a global cap (409/429); `Idempotency-Key` support; stale `running`/`queued` scans are failed automatically after a worker crash and stop blocking; structured JSON logs (scan id, stage, tool, elapsed) with secrets scrubbed; `/health/ready` checks database and queue without echoing details; unexpected errors return a generic envelope; a test fails if the frontend ever uses raw-HTML APIs.
- **Research harness:** see `research/README.md`. Run on the controlled synthetic fixture it measures normalization, dedup and conflict-label quality at 1.000 against known answers and shows how the optimizer and baselines compare. It is **not** evidence about real repositories.
- **Reproducible installs:** `backend/requirements.lock` (46 pins) and `frontend/package-lock.json`. CI workflow in `.github/workflows/ci.yml` (not yet run).
- **Status against the PRD checklist, gaps and deviations:** `docs/ACCEPTANCE.md`.

### Scanner licences (check before you distribute anything)
Semgrep CE engine LGPL-2.1 (its registry rules have their own licence), OSV-Scanner Apache-2.0, Gitleaks MIT, Trivy Apache-2.0. Pinned versions are build args in `backend/Dockerfile.worker`.

### Safe-use boundary
RepoSentry assesses and plans. It never executes repository code, applies updates, or opens pull requests. Priority scores sort findings for review; they are not a probability of compromise or a compliance result.

### Verified vs not verified (Stage 5)
| Item | Status |
|---|---|
| 269 backend tests (exports in all formats, no secrets in any export, CSV injection, SARIF structure, headers, idempotency, limits, crash recovery, log scrubbing, hostile text, harness) | Pass |
| 54 UI component tests (planner, dependencies list, findings drawer, badges, layout) | Pass |
| Controlled-fixture evaluation, deterministic across runs | Done (synthetic) |
| Graph rendering (React Flow) in a browser; layout logic only is unit-tested | **Not run** |
| Docker images, compose stack, worker hardening, CI workflow | **Not run** |
| Real repositories, real Semgrep/Trivy output, live EPSS/KEV, the 12-20 repository study | **Not run: needs your environment** |

## Stage 4 notes
- **At scan time** (while the source exists) RepoSentry reads `package-lock.json` (v1/v2/v3: packages, edges, declared ranges, prod/dev, direct/transitive) and pinned `requirements*.txt` (inventory only), stores them, then builds update candidates. Ecosystems without a parser still get a package node from the scanner finding, with compatibility "unknown".
- **Candidates** exist only when an advisory states a fixed version (never a guessed "latest safe"). One candidate per package instance per target version; it covers every finding of that package whose advisory ranges the target leaves. Several findings can share one update (the bundle).
- **Compatibility labels:** `constraint_consistent`, `major_review`, `conflict` (target outside a declared range, naming the range and who requires it), `unknown` (unparseable range, no constraint data, or an ecosystem not evaluated yet). No label claims build or test success. npm range matching is implemented and tested for `^ ~ x-ranges - || comparators`; tags, URLs and prereleases are "unknown", never "false".
- **Effort units** (heuristic, not hours): patch 1, minor 2, major 5, conflict 8, unknown +1.
- **Optimizer:** CP-SAT maximizes covered risk (then minimizes effort) under the budget, with at most one target per package instance and incompatible-pair support. One worker + fixed seed for reproducibility; settings, ortools version and effort table are stored with every plan. Solver status is stored and shown as-is (`OPTIMAL`, `FEASIBLE`, `UNKNOWN`...). If the solver returns nothing usable the plan falls back to greedy and says so.
- **Baselines:** `greedy` (best marginal risk per effort, stable tie-breaks) and `finding_first` (fix findings in priority order with the cheapest option, the "rank and fix individually" baseline). `algorithm=all` (default) runs all three on identical input.
- **Eligible findings:** open or acknowledged, scored, dependency category (already deduplicated). Accepted-risk, resolved and false-positive findings are left out, and the plan says how many.
- **Explanations:** each selected action has a reason, marginal risk and risk that only it covers; each excluded candidate has a reason (`over_budget`, `dominated`, `policy_excluded`, `same_package_alternative`, `incompatible`, `not_selected`, `no_eligible_findings`) and each uncovered finding says why (`no_fixed_version`, `no_eligible_candidate`).
- **API added:** `GET /scans/{id}/dependencies` (filtered subgraph, never the whole graph), `GET /scans/{id}/remediation-candidates`, `POST/GET /scans/{id}/remediation-plans`, `GET /remediation-plans/{id}`; finding detail now includes dependency paths. Plan generation is synchronous (time limit 1-30 s) rather than a 202 job, because the solver is time-bounded; say if you want it queued.
- **Migration 0003** is in batch mode so it runs on SQLite and PostgreSQL.

### Verified vs not verified (Stage 4)
| Item | Status |
|---|---|
| 242 backend tests: semver ranges (60+ cases), lockfile graphs (v1/v2/v3, nested copies), compatibility labels, resolves-by-range, optimizer vs brute force on random instances, bundles, determinism, fallback, policy, triage, persistence, cascade delete | Pass |
| Migration up, down and up again; no schema drift | Verified on SQLite (not on PostgreSQL) |
| **Large problems:** with a 10 s limit and one worker, CP-SAT proved nothing on large random instances (200+ findings, 150+ candidates; `FEASIBLE`). The greedy warm start makes it at least as good as greedy, but on those synthetic instances it did **not** beat greedy. Small and medium instances are solved exactly. Real repositories usually have far fewer candidates; Stage 5 measures this on real scans. | Measured |
| Lockfile parsing and candidate logic on real npm lockfiles from real repositories | **Not run**: tested on hand-built lockfiles and fixture advisories |
| Python (`requirements.txt`) constraints and any non-npm compatibility | Labelled "unknown"; not evaluated |
| Plan UI and graph UI | Not built yet (Stage 5) |

## Stage 3 notes
- **Pipeline:** scanners -> normalize to the canonical schema -> deduplicate -> enrich (KEV, EPSS) -> score -> store. Stages show on the scan page.
- **Dedup:** deterministic keys only (dependency: ecosystem + package + version + advisory, where a CVE alias beats GHSA/OSV ids; SAST: rule + path + lines + snippet hash; secret: Gitleaks fingerprint; IaC: check + path + resource + line). Merged findings keep every evidence record. "Possibly related" marking is **not** built yet.
- **Score** (`reposentry-heuristic@1.0.0`): weighted mean of Impact .35, Threat .30, Context .20, Evidence .15 over the factors that exist; weights are rescaled when factors are missing and the UI says so. EPSS stays its own 0-1 input (bucketed). KEV is a separate, visible floor of 85, not a replacement for EPSS. Bands: Critical 85+, High 65+, Medium 40+, Low. Every score stores its weights and mapping tables. These numbers are hypotheses to test in Stage 5, not facts.
- **Honesty rules:** missing EPSS/KEV shows N/A (never 0); a feed outage is shown on the scan and findings pages; reachability and exposure are always "unknown"; Gitleaks gives no severity, so secrets use a labelled category default (High); Gitleaks author/email/message are dropped.
- **Context** is inferred only from `package-lock.json` (prod/dev, direct/transitive). Other ecosystems have no context yet, so their score says "incomplete context".
- **Triage** (acknowledged, accepted risk, resolved, false positive) is stored in its own table; scanner data never changes.
- **API added:** `GET /scans/{id}/findings` (filters: q, severity, category, scanner, band, status, fix, kev, package; sort; limit/offset), `GET /scans/{id}/findings/summary`, `GET /findings/{id}`, `PATCH /findings/{id}/triage`.
- **Feeds:** KEV catalog and EPSS (FIRST API) are cached as snapshots (24 h) with date and checksum; each scan records the snapshots it used. Fetches use fixed HTTPS hosts, no redirects, a size cap and the public-IP check.

### Verified vs not verified (Stage 3)
| Item | Status |
|---|---|
| 136 backend tests: CVSS reference vectors, all four normalizers, dedup, scoring maths, enrichment (fresh/stale/outage), filters, pagination, triage, partial scans | Pass |
| Real Gitleaks output through normalize -> score -> API; token and author email absent from API output | Verified |
| Semgrep, OSV and Trivy normalizers | Tested on **hand-written fixtures** modelled on their documented JSON, not real output (those scanners couldn't run in my sandbox). The first real scan may expose field differences, which would show up as a `NORMALIZATION_ERROR` on that tool and a Partial scan, not wrong data. |
| Live EPSS/KEV download | **Not run** (no internet in my sandbox); parsing is tested on sample payloads |
| Findings table, drawer and filters in a browser | **Not run**: type-checked and built only. Try it and tell me what looks or behaves wrong. |

## Stage 2 notes
- Scan flow: pin SHA (`git ls-remote`) -> shallow clone (hooks off, no submodules, HTTPS only) -> size/file limits -> run each scanner independently -> `complete` / `partial` / `failed`.
- Final state: any scanner `failed`/`timed_out` -> **Partial**; every scanner failed -> **Failed**; `skipped` (e.g. no lockfiles) is not a failure but shows as missing coverage.
- Raw scanner output is stored as artifacts after redaction (structured for Gitleaks, pattern pass for all tools). Clones are deleted on success and failure; stale clones/artifacts are swept at job start (7-day artifact retention).
- Scanner counts are raw tool results. Normalization into the canonical schema is Stage 3.
- Migrations: `alembic upgrade head` runs when the API container starts.

### Verified vs not verified
| Item | Status |
|---|---|
| 73 backend tests (fakes, fixtures, process limits, redaction) | Pass |
| Real `git ls-remote` + clone + checkout of a public repo | Verified |
| Real Gitleaks 8.21.2 on a seeded repo; token absent from raw and stored output | Verified |
| Real OSV-Scanner 2.0.0 flags (parses lockfile) | Flags verified; the vulnerability lookup needs internet access to api.osv.dev, which the build sandbox lacked |
| Semgrep and Trivy CLI flags, Docker image builds, compose hardening | **Not run**: verify with `docker compose build` and a real scan |

First real run: add a small public repo with a `package-lock.json`, scan it, and check the coverage table. If a Semgrep or Trivy flag differs in your pinned version, fix it in `backend/app/scanners/`.

## Stage 1 notes
- Tables were created with `create_all` in Stage 1; Stage 2 replaced that with Alembic (PostgreSQL).
- shadcn/ui, React Flow, TanStack Table and Lucide are added in the stages that need them.

## Cloud deployment preparation (free-tier demo architecture)

RepoSentry supports both local Docker Compose and a zero-cost cloud demo topology:
- **Frontend:** Cloudflare Pages (`VITE_API_BASE_URL`)
- **API:** Northflank Sandbox (`uvicorn app.main:app`)
- **Worker:** Northflank manual job running RQ in burst mode (`rq worker scans --burst`)
- **Database:** Neon PostgreSQL (`RS_DATABASE_URL`)
- **Queue:** Upstash Redis (`RS_REDIS_URL`)
- **Artifacts:** Cloudflare R2 private bucket (`RS_STORAGE_BACKEND=s3`)

### Local development configuration
Local Docker Compose uses `RS_STORAGE_BACKEND=local` (shared `/data/artifacts` volume) and `RS_WORKER_DISPATCH_MODE=local` (continuous `rq worker scans` container), with `VITE_API_BASE_URL` unset so Vite proxies `/api` to `http://api:8000` (or `http://localhost:8000`).

### Production environment variables
See [`.env.example`](.env.example) for the complete list of placeholder variables:
- **PostgreSQL & Redis:** `RS_DATABASE_URL`, `RS_REDIS_URL`
- **CORS:** `RS_CORS_ORIGINS` as a JSON array (e.g. `["https://your-demo.pages.dev"]`; no wildcard `*` in production)
- **Frontend:** `VITE_API_BASE_URL` (e.g. `https://your-api.northflank.app`)
- **Private object storage (R2/S3):** `RS_STORAGE_BACKEND=s3`, `RS_S3_ENDPOINT_URL`, `RS_S3_BUCKET`, `RS_S3_ACCESS_KEY_ID`, `RS_S3_SECRET_ACCESS_KEY`, `RS_S3_REGION=auto`
- **Worker dispatch:** `RS_WORKER_DISPATCH_MODE=northflank_job`, `RS_NORTHFLANK_API_TOKEN`, `RS_NORTHFLANK_PROJECT_ID`, `RS_NORTHFLANK_JOB_ID`
- **Scan limits:** `RS_MAX_ACTIVE_SCANS=1` (recommended for free-tier concurrency)

### Build & runtime commands
- **Frontend build (Cloudflare Pages):**
  ```bash
  cd frontend && npm ci && npm run build
  ```
- **Database migrations (run before starting API in production):**
  ```bash
  cd backend && alembic upgrade head
  ```
- **Backend API command (Northflank Sandbox):**
  ```bash
  uvicorn app.main:app --host 0.0.0.0 --port 8000
  ```
- **Worker job command (Northflank manual job, burst mode):**
  ```bash
  rq worker scans --burst --url "$RS_REDIS_URL"
  ```

### Private artifact storage & free-tier limitations
- Keep the Cloudflare R2 bucket **private** (no public bucket URL); only the API and worker hold `RS_S3_ACCESS_KEY_ID` / `RS_S3_SECRET_ACCESS_KEY`. Temporary Git clones and scanner workspaces remain local to the worker's ephemeral filesystem.
- Free-tier constraints: set `RS_MAX_ACTIVE_SCANS=1` to stay within Northflank/Neon/Upstash memory and connection limits; cold starts on Northflank Sandbox or Neon may add a few seconds to the first request; burst workers exit once the `scans` queue is empty.
