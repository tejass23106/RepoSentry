<div align="center">

# 🛡️ RepoSentry

### Intelligent Repository Security Analysis & Risk-Optimized Remediation

**Find vulnerabilities. Understand dependencies. Prioritize fixes intelligently.**

[![GitHub](https://img.shields.io/badge/GitHub-Repository-181717?style=for-the-badge&logo=github)](https://github.com/tejass23106/RepoSentry)

</div>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Problem Statement](#-problem-statement)
- [Key Features](#-key-features)
- [How RepoSentry Works](#-how-reposentry-works)
- [Security Scanners](#-security-scanners)
- [Risk Scoring Engine](#-risk-scoring-engine)
- [Dependency Graph Analysis](#-dependency-graph-analysis)
- [Intelligent Remediation Planner](#-intelligent-remediation-planner)
- [Technology Stack](#-technology-stack)
- [System Architecture](#-system-architecture)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [Environment Configuration](#-environment-configuration)
- [Running the Application](#-running-the-application)
- [Testing](#-testing)
- [API Overview](#-api-overview)
- [Security Architecture](#-security-architecture)
- [Research and Evaluation](#-research-and-evaluation)
- [Deployment Architecture](#-deployment-architecture)
- [Known Limitations](#-known-limitations)
- [Future Improvements](#-future-improvements)
- [Author](#-author)

---

## 🔍 Overview

Modern software applications depend on hundreds or thousands of third-party packages. These dependencies can introduce vulnerabilities, exposed secrets, insecure configurations, and other security weaknesses.

Traditional security scanners identify problems, but developers still need to determine:

- Which findings should be fixed first?
- Which vulnerabilities affect the same dependency?
- Which package updates can resolve multiple findings?
- Could an update introduce dependency conflicts?
- How should limited remediation effort be allocated?
- Which findings represent the greatest risk?

**RepoSentry addresses these challenges by combining security scanning with dependency intelligence and optimization-based remediation planning.**

It transforms raw scanner output into structured security findings, enriches them with threat intelligence, calculates risk priorities, analyzes dependency relationships, and generates explainable remediation plans.

RepoSentry is designed as a defensive security analysis platform. It analyzes repositories without executing their source code or automatically modifying their dependencies.

---

## 🎯 Problem Statement

Security scanners frequently operate independently and produce large volumes of findings.

This creates several challenges:

1. **Fragmented security information:** Different scanners generate different output formats and classifications.
2. **Duplicate findings:** Multiple scanners may report related security issues.
3. **Unclear priorities:** Developers may struggle to determine which issues require immediate attention.
4. **Dependency complexity:** Updating one package can affect several other packages.
5. **Remediation conflicts:** A seemingly simple update may violate dependency version constraints.
6. **Limited resources:** Development teams cannot always fix every vulnerability immediately.

RepoSentry provides a unified workflow for discovering, understanding, prioritizing, and planning security remediation.

---

## ✨ Key Features

### 1. Multi-Scanner Security Analysis

Integrates multiple security tools into a unified scanning pipeline:

- Gitleaks – exposed secrets and credentials.
- Semgrep – static application security analysis.
- OSV-Scanner – open-source dependency vulnerability detection.
- Trivy – vulnerability and security configuration scanning.

Each scanner runs independently, allowing RepoSentry to preserve partial results when an individual scanner fails.

### 2. Repository Analysis

- Analyze public GitHub repositories.
- Validate repository URLs.
- Resolve and pin the target commit SHA.
- Perform shallow Git clones.
- Disable Git hooks and submodules.
- Apply repository and file-size limits.
- Remove temporary repository clones after scanning.

### 3. Unified Finding Management

- Normalize scanner output into a canonical finding format.
- Deduplicate findings using deterministic identifiers.
- Preserve individual evidence records.
- Filter findings by severity, category, scanner, status, package, and other attributes.
- Search and sort security findings.
- Track triage status.

### 4. Threat Intelligence Enrichment

- EPSS vulnerability exploitation probability data.
- CISA Known Exploited Vulnerabilities (KEV) catalog.
- CVSS-based impact information.
- Threat intelligence snapshots with timestamps and checksums.
- Cached intelligence data and outage handling.

### 5. Risk Prioritization

- Weighted risk scoring.
- Critical, High, Medium, and Low priority bands.
- Threat intelligence integration.
- Context and evidence-based scoring.
- Transparent score explanations.
- Stored scoring weights and model versions.

### 6. Dependency Intelligence

- Dependency graph extraction.
- Package relationship visualization.
- Direct and transitive dependency identification.
- npm package-lock parsing.
- Version constraint analysis.
- Update candidate generation.
- Compatibility classification.

### 7. Intelligent Remediation Planning

- Constraint Programming optimization using Google OR-Tools CP-SAT.
- Greedy optimization baseline.
- Finding-first remediation baseline.
- Risk coverage maximization.
- Remediation effort budgeting.
- Package update conflict detection.
- Explainable selected and excluded actions.

### 8. Security Policies

- Create, edit, and delete security policies.
- Configure risk scoring weights.
- Configure remediation effort units.
- Exclude selected packages.
- Enable consistent-only planning.
- Select a default policy.
- Preserve policy snapshots for individual scans.

### 9. Reports and Exports

Export security information in multiple formats:

| Format | Purpose |
|---|---|
| JSON | Detailed reproducibility and analysis bundle |
| CSV | Spreadsheet-friendly findings and remediation data |
| SARIF 2.1.0 | Static analysis result interchange |
| PDF | Human-readable security report |
| CycloneDX SBOM | Software component inventory and dependency information |

### 10. Modern Dashboard

- Security overview dashboard.
- Scan progress and scanner coverage.
- Findings management.
- Finding detail drawer.
- Dependency graph visualization.
- Remediation planner.
- Policy management.
- Reports and exports.
- Responsive layouts.
- Keyboard navigation and accessibility testing.

---

## ⚙️ How RepoSentry Works

The application follows a multi-stage security analysis pipeline.

```text
                  GitHub Repository
                         |
                         v
                Repository Validation
                         |
                         v
                Resolve Commit SHA
                         |
                         v
                  Shallow Git Clone
                         |
                         v
              Repository Security Scanning
                         |
          +--------------+--------------+
          |              |              |
          v              v              v
       Gitleaks       Semgrep       OSV-Scanner
          |              |              |
          +--------------+--------------+
                         |
                         v
                       Trivy
                         |
                         v
               Finding Normalization
                         |
                         v
                Finding Deduplication
                         |
                         v
              Threat Intelligence Data
                    EPSS + KEV
                         |
                         v
                 Risk Scoring Engine
                         |
                         v
                Findings & Evidence
                         |
             +-----------+-----------+
             |                       |
             v                       v
       Dependency Graph        Security Reports
             |
             v
       Update Candidates
             |
             v
    Compatibility Analysis
             |
             v
      Remediation Optimizer
             |
       +-----+-----+
       |     |     |
       v     v     v
      CP-SAT Greedy Finding-First
       |     |     |
       +-----+-----+
             |
             v
       Explainable Plan
             |
             v
        Dashboard / Export
```

### Workflow Explanation

**Step 1 – Repository validation**

The user submits a repository URL. RepoSentry validates the URL and resolves the repository's target commit.

**Step 2 – Repository acquisition**

The application performs a controlled shallow clone of the repository. Git hooks and submodules are disabled.

**Step 3 – Security scanning**

The worker executes the configured security scanners independently and collects their outputs.

**Step 4 – Normalization and deduplication**

Different scanner outputs are transformed into a common finding schema. Duplicate findings are identified while retaining their evidence.

**Step 5 – Threat intelligence enrichment**

Findings are enriched with available EPSS and KEV information.

**Step 6 – Risk prioritization**

The risk engine calculates explainable priority scores using the available impact, threat, context, and evidence factors.

**Step 7 – Dependency analysis**

The application extracts package relationships, builds a dependency graph, and identifies possible package updates.

**Step 8 – Remediation optimization**

The optimizer compares possible package updates and selects actions based on risk coverage and available effort.

**Step 9 – Results and reporting**

Users can explore findings, inspect dependencies, review remediation plans, and export reports.

---

## 🔬 Security Scanners

RepoSentry integrates four security scanning tools.

| Scanner | Security Category | Purpose |
|---|---|---|
| Gitleaks | Secret Detection | Detects exposed API keys, tokens, passwords, and other secrets. |
| Semgrep | Static Analysis | Identifies potentially insecure code patterns. |
| OSV-Scanner | Dependency Security | Detects known vulnerabilities in open-source dependencies. |
| Trivy | Vulnerability & Configuration Analysis | Scans supported software artifacts and configuration targets. |

### Independent Scanner Execution

Each scanner is executed independently.

RepoSentry tracks individual scanner states:

- Completed
- Failed
- Timed out
- Skipped

A scan can be marked **Partial** when one or more scanners fail or time out while others provide results.

A scan is marked **Failed** when all scanners fail.

Skipped scanners are treated as missing coverage rather than automatic failures.

This prevents one scanner failure from unnecessarily discarding useful results from other scanners.

---

## 📊 Risk Scoring Engine

RepoSentry uses a weighted heuristic risk-scoring model.

Model identifier:

`reposentry-heuristic@1.0.0`

The scoring engine considers four primary factors:

| Factor | Weight |
|---|---:|
| Impact | 35% |
| Threat | 30% |
| Context | 20% |
| Evidence | 15% |

The conceptual scoring formula is:

```text
Risk Score =
    (Impact × 0.35) +
    (Threat × 0.30) +
    (Context × 0.20) +
    (Evidence × 0.15)
```

When a factor is unavailable, the available weights are rescaled rather than treating missing information as zero.

KEV information introduces a separate visible score floor of 85.

### Risk Categories

| Score | Priority |
|---|---|
| 85–100 | Critical |
| 65–84 | High |
| 40–64 | Medium |
| Below 40 | Low |

The dashboard presents the score alongside its contributing factors and available evidence.

**Important:** These scores are heuristic prioritization indicators. They are not probabilities of compromise, guaranteed exploitability measurements, or compliance certifications.

---

## 🌐 Dependency Graph Analysis

RepoSentry analyzes dependency relationships to understand how package updates may affect a project.

### Capabilities

- Extract package dependencies.
- Identify direct and transitive dependencies.
- Build dependency relationships.
- Visualize package connections.
- Associate dependency vulnerabilities with affected packages.
- Identify candidate package updates.
- Evaluate version compatibility.

### Supported Dependency Information

The current dependency parser supports npm `package-lock.json` versions 1, 2, and 3.

It also inventories pinned versions from Python `requirements*.txt` files.

Python dependency constraint compatibility is not currently evaluated by the remediation engine.

### Compatibility Classification

| Classification | Meaning |
|---|---|
| `constraint_consistent` | Proposed target satisfies the evaluated declared constraints. |
| `major_review` | Major-version update requiring additional review. |
| `conflict` | Proposed target violates a declared dependency constraint. |
| `unknown` | Compatibility cannot be established reliably. |

A compatibility label does not guarantee that an application will build or pass its tests after an update.

---

## 🧠 Intelligent Remediation Planner

One of RepoSentry's core features is its optimization-based remediation planner.

Instead of simply sorting vulnerabilities by severity, RepoSentry evaluates package update candidates and their combined risk coverage.

### Optimization Algorithms

**1. CP-SAT Optimizer**

Uses Google OR-Tools Constraint Programming to maximize covered risk while minimizing remediation effort under a defined budget.

It considers:

- Risk coverage.
- Package update candidates.
- Dependency compatibility.
- Incompatible update combinations.
- Remediation effort.
- Package-level selection constraints.

**2. Greedy Algorithm**

Selects remediation actions using marginal risk coverage per unit of effort.

**3. Finding-First Baseline**

Processes eligible findings in priority order and selects the cheapest available remediation option.

### Effort Units

| Update Classification | Effort Units |
|---|---:|
| Patch | 1 |
| Minor | 2 |
| Major | 5 |
| Conflict | 8 |
| Unknown | Additional review effort |

These are heuristic effort units, not actual engineering hours.

### Explainable Decisions

The planner explains:

- Why an action was selected.
- How much risk it covers.
- Its marginal risk contribution.
- Why another candidate was excluded.
- Which findings remain uncovered.
- Whether the solver found an optimal or feasible solution.
- Whether the greedy fallback was used.

This makes remediation planning more transparent and useful for developers.

---

## 🧰 Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React 19, TypeScript, Vite |
| Styling | Tailwind CSS 4 |
| UI Components | Radix UI |
| Icons | Lucide React |
| Routing | React Router |
| Data Management | TanStack Query |
| Dependency Visualization | React Flow |
| Backend | Python 3.12, FastAPI |
| API Validation | Pydantic |
| Database | PostgreSQL 16 |
| ORM | SQLAlchemy |
| Database Migrations | Alembic |
| Background Jobs | Redis, RQ |
| Optimization | Google OR-Tools CP-SAT |
| Security Scanning | Gitleaks, Semgrep, OSV-Scanner, Trivy |
| Threat Intelligence | EPSS, CISA KEV |
| Reporting | ReportLab, pypdf |
| SBOM | CycloneDX |
| Testing | Pytest, Vitest, Playwright, axe-core |
| Infrastructure | Docker, Docker Compose |
| CI | GitHub Actions |

---

## 🏗️ System Architecture

RepoSentry follows a frontend/backend architecture with asynchronous background scanning.

### Frontend

The React application provides the user interface for:

- Repository management.
- Scan creation and monitoring.
- Findings exploration.
- Dependency visualization.
- Remediation planning.
- Policy configuration.
- Report generation.

### Backend API

FastAPI handles:

- Repository and scan management.
- API validation.
- Database operations.
- Findings and evidence.
- Risk scoring.
- Dependency analysis.
- Remediation planning.
- Report exports.

### Background Worker

The RQ worker processes long-running scanning jobs independently of the API server.

It handles repository acquisition, scanner execution, output processing, and scan pipeline operations.

### Database

PostgreSQL stores:

- Projects.
- Scans.
- Scanner execution records.
- Findings.
- Evidence.
- Triage information.
- Dependency graphs.
- Remediation candidates.
- Remediation plans.
- Security policies.

Alembic manages database schema migrations.

### Redis

Redis acts as the background job queue used by the RQ worker.

### Artifact Storage

Scanner artifacts and generated files are stored through the application's storage layer.

Local Docker Compose uses a shared artifact volume. The application also includes S3-compatible storage configuration for cloud deployment.

---

## 📁 Project Structure

```text
RepoSentry/
│
├── .github/
│   └── workflows/
│       └── ci.yml
│
├── backend/
│   ├── app/
│   │   ├── api/                  # REST API endpoints
│   │   ├── core/                 # Configuration and security utilities
│   │   ├── correlation/          # Finding correlation
│   │   ├── db/                   # Database connections
│   │   ├── dependency_graph/     # Dependency extraction
│   │   ├── intelligence/         # CVSS, EPSS and KEV enrichment
│   │   ├── models/               # Database models
│   │   ├── normalization/        # Scanner output normalization
│   │   ├── optimizer/            # CP-SAT and greedy optimization
│   │   ├── remediation/          # Update candidates and planning
│   │   ├── risk_engine/          # Risk scoring
│   │   ├── scanners/             # Scanner integrations
│   │   ├── schemas/              # API schemas
│   │   ├── services/             # Business logic
│   │   └── worker/               # Background scan jobs
│   │
│   ├── migrations/               # Alembic migrations
│   ├── tests/                    # Backend tests
│   ├── Dockerfile
│   ├── Dockerfile.worker
│   ├── requirements.txt
│   ├── requirements.lock
│   └── semgrep_rules.yaml
│
├── frontend/
│   ├── src/
│   │   ├── components/           # Reusable UI components
│   │   ├── lib/                  # API, theme and utility logic
│   │   ├── pages/                # Application pages
│   │   └── test/                 # Frontend tests
│   ├── package.json
│   └── vite.config.ts
│
├── e2e/                          # Browser end-to-end tests
│
├── docs/
│   ├── ACCEPTANCE.md
│   └── sbom.cdx.json
│
├── research/
│   ├── controlled/
│   ├── results/
│   ├── evaluate.py
│   └── README.md
│
├── scripts/
│   ├── make_sbom.py
│   └── smoke_scan.py
│
├── .env.example
├── .gitignore
├── docker-compose.yml
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites

Install the following before running RepoSentry:

- Git
- Docker Desktop
- Docker Compose
- Node.js 22 or compatible runtime for frontend development
- Python 3.12 for running backend commands outside Docker

Docker Desktop must be running before starting the application.

### 1. Clone the Repository

```bash
git clone https://github.com/tejass23106/RepoSentry.git
cd RepoSentry
```

### 2. Configure Environment Variables

Create a local environment file if you need configuration overrides:

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

The Docker Compose file provides local development defaults for PostgreSQL and Redis.

Do not commit real credentials or API tokens.

### 3. Build and Start the Application

```bash
docker compose up --build
```

Docker Compose starts:

- PostgreSQL database.
- Redis queue.
- FastAPI backend.
- Background scanning worker.
- React frontend.

The API runs database migrations automatically during startup.

### 4. Open the Application

| Service | URL |
|---|---|
| Frontend | http://localhost:5173 |
| Backend API | http://localhost:8000 |
| Swagger API Docs | http://localhost:8000/docs |
| ReDoc API Docs | http://localhost:8000/redoc |
| Health Check | http://localhost:8000/api/v1/health |
| Readiness Check | http://localhost:8000/api/v1/health/ready |

### 5. Stop the Application

```bash
docker compose down
```

To remove local database and artifact volumes as well:

```bash
docker compose down -v
```

**Warning:** The `-v` option deletes the persistent Docker volumes, including local database data and stored artifacts.

---

## 🔐 Environment Configuration

RepoSentry uses environment variables for database connections, Redis, CORS, storage, worker dispatch, and scan configuration.

See [`.env.example`](.env.example) for the complete configuration template.

| Variable | Purpose |
|---|---|
| `RS_DATABASE_URL` | PostgreSQL connection URL |
| `RS_REDIS_URL` | Redis connection URL |
| `RS_CORS_ORIGINS` | Allowed frontend origins |
| `VITE_API_BASE_URL` | Frontend API base URL |
| `RS_AUTH_COOKIE_NAME` | Name of the HttpOnly browser session cookie |
| `RS_AUTH_COOKIE_SECURE` | Require HTTPS for the session cookie |
| `RS_AUTH_COOKIE_SAMESITE` | Cookie SameSite policy (`none` requires `Secure=true`) |
| `RS_AUTH_SESSION_TTL_HOURS` | Session lifetime |
| `RS_RATE_LIMIT_ENABLED` | Enable Redis-backed abuse protection |
| `RS_REGISTER_RATE_LIMIT` | Registration attempts per IP/email window |
| `RS_LOGIN_RATE_LIMIT` | Login attempts per IP/email window |
| `RS_SCAN_RATE_LIMIT` | Scan starts per user/IP hour |
| `RS_STORAGE_BACKEND` | Local or S3-compatible artifact storage |
| `RS_S3_ENDPOINT_URL` | S3-compatible storage endpoint |
| `RS_S3_BUCKET` | Artifact bucket |
| `RS_S3_ACCESS_KEY_ID` | Storage access key |
| `RS_S3_SECRET_ACCESS_KEY` | Storage secret |
| `RS_S3_REGION` | Storage region |
| `RS_WORKER_DISPATCH_MODE` | Worker dispatch strategy |
| `RS_NORTHFLANK_API_TOKEN` | Northflank API token |
| `RS_NORTHFLANK_PROJECT_ID` | Northflank project |
| `RS_NORTHFLANK_JOB_ID` | Northflank worker job |
| `RS_MAX_ACTIVE_SCANS` | Maximum concurrent scans |
| `RS_SCAN_STALE_MINUTES` | Stale scan timeout |
| `RS_ARTIFACT_RETENTION_DAYS` | Artifact retention period |
| `RS_WORKSPACE_TTL_MINUTES` | Temporary workspace lifetime |
| `RS_SEMGREP_CONFIG` | Optional Semgrep rules configuration |

For production, use your cloud provider's secret manager instead of committing credentials to the repository.

### API authentication and CORS

The browser uses account registration and login with server-side Argon2id password hashes and HttpOnly session cookies. All project, scan, finding, remediation, export, and policy routes require an active session; mutating requests also require a CSRF token. Health endpoints remain public. Redis must be available when `RS_RATE_LIMIT_ENABLED=true`; unavailable abuse protection rejects auth and scan-start requests rather than silently bypassing limits.

Set `RS_AUTH_COOKIE_SECURE=true` in production. For a frontend and API on different sites, also set `RS_AUTH_COOKIE_SAMESITE=none`; this combination is validated at startup and requires HTTPS. Same-site/local deployments can use `lax`.

Set `RS_CORS_ORIGINS` to an explicit JSON list of frontend origins, with no wildcard. Redis-backed limits are shared across API replicas. Existing projects and policies are retained by the ownership migration but remain unassigned and inaccessible until explicitly migrated to an account; they are not exposed to newly registered users.

---

## 🧪 Testing

RepoSentry includes backend, frontend, browser end-to-end, and accessibility tests.

### Backend Tests

```bash
cd backend

pip install -r requirements.txt

python -m pytest -q
```

### Frontend Tests

```bash
cd frontend

npm ci

npm test
```

### Frontend Production Build

```bash
npm run build
```

### Browser End-to-End Tests

Install the E2E dependencies:

```bash
pip install -r e2e/requirements.txt

playwright install chromium
```

Build the frontend:

```bash
cd frontend
npm ci
npm run build
cd ..
```

Run browser tests:

```bash
python -m pytest e2e
```

These tests exercise the application through a real Chromium browser. The E2E test harness replaces external network access and scanner binaries with controlled test implementations; it does not validate the real scanner engines.

### Smoke Test

With the Docker Compose stack running:

```bash
python scripts/smoke_scan.py octocat/Hello-World
```

A larger repository can also be tested:

```bash
python scripts/smoke_scan.py axios/axios --expect partial
```

The smoke test reports scan stages, scanner states, findings, exports, and remediation planning results.

---

## 🔌 API Overview

RepoSentry exposes REST APIs through FastAPI.

Base URL:

```text
http://localhost:8000/api/v1
```

Interactive documentation:

```text
http://localhost:8000/docs
```

### Main API Capabilities

| API Area | Functionality |
|---|---|
| Projects | Create and manage repositories |
| Scans | Create, retrieve, monitor, and cancel scans |
| Findings | Retrieve, filter, and triage findings |
| Dependencies | Retrieve dependency graphs |
| Remediation | Generate and inspect remediation plans |
| Policies | Manage security and remediation policies |
| Exports | Generate JSON, CSV, SARIF, PDF, and SBOM reports |
| Health | Check service health and readiness |

### Important Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/health` | Health check |
| GET | `/api/v1/health/ready` | Database and queue readiness |
| GET | `/api/v1/scans/{id}/findings` | Retrieve scan findings |
| GET | `/api/v1/scans/{id}/dependencies` | Retrieve dependency graph |
| GET | `/api/v1/scans/{id}/remediation-candidates` | Retrieve update candidates |
| POST | `/api/v1/scans/{id}/remediation-plans` | Generate remediation plans |
| POST | `/api/v1/scans/{id}/cancel` | Cancel an active scan |
| GET | `/api/v1/scans/{id}/export` | Export scan results |
| GET | `/api/v1/policies` | Retrieve saved policies |

Refer to Swagger documentation for complete request and response schemas.

---

## 🔒 Security Architecture

Security is a core design consideration in RepoSentry.

### Repository Handling

- HTTPS-only repository access.
- Repository URL validation.
- Public-IP validation for outbound destinations.
- Commit SHA pinning.
- Shallow cloning.
- Git hooks disabled.
- Submodules disabled.
- Repository size and file limits.
- Temporary clone cleanup.

### Worker Isolation

The Docker worker is configured with:

- Non-root execution.
- Read-only root filesystem.
- Dropped Linux capabilities.
- `no-new-privileges`.
- Temporary workspace storage.
- Process and memory limits.

### Data Protection

- Scanner artifact redaction.
- Secret filtering.
- Structured logging.
- Sensitive information scrubbing.
- Generic unexpected-error responses.
- Controlled artifact retention.

### Important Security Boundary

RepoSentry is an analysis and planning platform.

It does **not**:

- Execute repository source code.
- Automatically modify project dependencies.
- Apply remediation actions.
- Automatically create pull requests.
- Guarantee that a proposed update will build or pass tests.

All remediation decisions remain under developer control.

---

## 📚 Research and Evaluation

RepoSentry includes a controlled research harness under the `research/` directory.

It evaluates:

- Finding normalization.
- Deduplication quality.
- Conflict classification.
- Remediation optimization.
- Greedy and finding-first baselines.

The controlled synthetic fixture has demonstrated 1.000 measured quality for its predefined normalization, deduplication, and conflict-label evaluation.

This result applies only to the controlled synthetic fixture. It should not be interpreted as a real-world detection accuracy or vulnerability discovery rate.

Additional details are available in [`research/README.md`](research/README.md).

Project acceptance criteria and implementation status are documented in [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md).

---

## ☁️ Deployment Architecture

RepoSentry is designed to support local Docker deployment and a cloud demonstration architecture.

### Local Deployment

The default deployment uses Docker Compose:

| Component | Service |
|---|---|
| Frontend | React + Vite |
| API | FastAPI |
| Database | PostgreSQL 16 |
| Queue | Redis 7 |
| Worker | RQ |
| Storage | Shared Docker volume |

### Planned Cloud Architecture

The repository includes configuration preparation for the following cloud architecture:

| Component | Proposed Platform |
|---|---|
| Frontend | Cloudflare Pages |
| Backend API | Northflank Sandbox |
| Background Worker | Northflank Manual Job |
| Database | Neon PostgreSQL |
| Queue | Upstash Redis |
| Artifact Storage | Cloudflare R2 |

This is a deployment architecture supported by configuration in the project, not a claim that a public production deployment is currently live.

---

## ⚠️ Known Limitations

RepoSentry is an evolving security analysis platform. Some capabilities have important boundaries.

- Scanner coverage depends on the availability and configuration of external scanner tools.
- OSV vulnerability lookups require access to the OSV vulnerability service.
- Semgrep registry rules may require network access; local rules can be configured.
- EPSS and KEV enrichment depend on external threat intelligence feeds.
- Trivy and other scanners may report partial coverage depending on repository contents.
- Python dependency compatibility is not yet evaluated by the remediation engine.
- npm compatibility analysis supports a defined subset of version ranges; unsupported expressions are classified as unknown.
- Dependency compatibility does not guarantee application build or runtime success.
- The risk-scoring model is heuristic and requires broader real-world evaluation.
- CP-SAT may return a feasible rather than proven optimal solution when its time limit is reached.
- The controlled research evaluation is based on synthetic data.
- Manual screen-reader testing has not been completed.

See [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md) for detailed implementation status and verification notes.

---

## 🛣️ Future Improvements

Potential areas for continued development include:

- Expanded dependency ecosystem support.
- Improved Python dependency compatibility analysis.
- Broader real-world repository evaluation.
- More advanced risk-scoring validation.
- Additional security scanner integrations.
- Improved optimization performance for large dependency graphs.
- Expanded threat intelligence integrations.
- Cloud deployment and operational monitoring.
- Additional accessibility validation.
- Automated CI verification and security regression testing.

---

## 👨‍💻 Author

<div align="center">

### Tejas Kumar S

Computer Science Engineering Student | Software Developer

[![GitHub](https://img.shields.io/badge/GitHub-tejass23106-181717?style=for-the-badge&logo=github)](https://github.com/tejass23106)

[![RepoSentry](https://img.shields.io/badge/Project-RepoSentry-2563EB?style=for-the-badge&logo=github)](https://github.com/tejass23106/RepoSentry)

</div>

---

<div align="center">

**RepoSentry — From Security Findings to Intelligent Remediation.**

Built with a focus on security, transparency, and explainable decision-making.

</div>