# RepoSentry evaluation: controlled-synthetic-fixture

## Run record

- **repository:** https://github.com/synthetic/controlled-fixture
- **commit:** ffffffffffffffffffffffffffffffffffffffff
- **scan_state:** complete
- **scoring model:** reposentry-heuristic@1.0.0
- **tools:** semgrep fixture (completed), osv-scanner fixture (completed), gitleaks fixture (completed), trivy fixture (completed)
- **feeds:** {"kev": {"status": "ok", "snapshot_id": "f4f3569d-5eea-457c-a746-b4420e523b09", "catalog_date": "2030-01-01", "retrieved_at": "2026-11-18T11:42:58.202649+00:00"}, "epss": {"status": "ok", "snapshot_ids": ["0bd2f1cc-7e60-4ecf-bfd0-c2819dc7e1c0"]}}
- **findings:** 69
- **candidates:** 41
- **evaluated:** 2026-11-18T11:42:58.753050+00:00
- **scan started/finished:** 2026-11-18T11:42:58.184466+00:00 / 2026-11-18T11:42:58.284250+00:00

## Limitations

- Effort units are relative heuristics, not engineering hours.
- Weights and cutoffs of the v1 score are hypotheses; this report does not claim universal superiority.
- A listed fixed version does not prove runtime compatibility; the compatibility ground truth comes from the label file.
- Public repositories may not represent production exposure.
- SYNTHETIC DATA: packages, advisories, exploitation labels and the EPSS/KEV noise are invented by research/controlled/make_fixture.py (seed 20261116). These numbers check the harness and pipeline; they are not evidence about real repositories.

## RQ1: ranking quality (Risk Coverage@K, higher is better)

| Ordering | @1 | @3 | @5 | @10 | @20 | K for 80% |
|---|---|---|---|---|---|---|
| A: CVSS only | 0.022 | 0.052 | 0.067 | 0.170 | 0.467 | 53 |
| B: CVSS + EPSS + KEV | 0.074 | 0.156 | 0.200 | 0.296 | 0.400 | 51 |
| Proposed (RepoSentry v1) | 0.074 | 0.156 | 0.200 | 0.296 | 0.496 | 51 |
| Ablation: no context | 0.022 | 0.104 | 0.200 | 0.296 | 0.496 | 51 |
| Ablation: no EPSS/KEV | 0.007 | 0.089 | 0.119 | 0.170 | 0.385 | 53 |

## RQ2: remediation under an effort budget

`ref` = ground-truth reference weight covered (the evaluation metric). `obj` = risk points covered under the risk scores that run optimized. An optimizer can only be expected to win on `obj`; it beats a baseline on `ref` only to the extent its risk scores agree with the labels.

| Method | B=4 | B=8 | B=12 | B=20 |
|---|---|---|---|---|
| Optimizer (CP-SAT), proposed risk | ref 24 / obj 576.8 (4 act, eff 4) | ref 31 / obj 968.6 (7 act, eff 8) | ref 50 / obj 1254.6 (10 act, eff 12) | ref 62 / obj 1673.4 (17 act, eff 20) |
| Greedy baseline, proposed risk | ref 24 / obj 576.8 (4 act, eff 4) | ref 41 / obj 961.6 (8 act, eff 8) | ref 50 / obj 1254.6 (10 act, eff 12) | ref 62 / obj 1673.4 (17 act, eff 20) |
| Finding-by-finding baseline | ref 25 / obj 411.6 (3 act, eff 4) | ref 31 / obj 761.7 (6 act, eff 8) | ref 28 / obj 482.6 (4 act, eff 12) | ref 39 / obj 1102.7 (10 act, eff 20) |
| Ablation: no bundling (= finding-by-finding) | ref 25 / obj 411.6 (3 act, eff 4) | ref 31 / obj 761.7 (6 act, eff 8) | ref 28 / obj 482.6 (4 act, eff 12) | ref 39 / obj 1102.7 (10 act, eff 20) |
| Ablation: optimizer, CVSS-only risk | ref 20 / obj 715.0 (4 act, eff 4) | ref 27 / obj 1200.0 (7 act, eff 8) | ref 46 / obj 1540.0 (11 act, eff 12) | ref 58 / obj 2034.0 (16 act, eff 20) |
| Ablation: optimizer, no context | ref 24 / obj 556.0 (4 act, eff 4) | ref 31 / obj 922.2 (7 act, eff 8) | ref 50 / obj 1179.4 (10 act, eff 12) | ref 62 / obj 1555.5 (16 act, eff 20) |
| Ablation: optimizer, no EPSS/KEV | ref 20 / obj 675.1 (4 act, eff 4) | ref 27 / obj 1163.8 (7 act, eff 8) | ref 46 / obj 1518.3 (11 act, eff 12) | ref 60 / obj 2017.6 (16 act, eff 20) |

Coverable by some update: 49 findings, reference weight 85.

| Reach 80% of coverable weight | Budget | Updates | Effort |
|---|---|---|---|
| Optimizer (CP-SAT) | 26 | 20 | 26 |
| Greedy baseline | 27 | 22 | 27 |
| Finding-by-finding baseline | 51 | 24 | 51 |

Solver statuses seen: HEURISTIC, OPTIMAL.

## RQ3: compatibility-aware selection (optimizer, every budget)

| Policy | Plans | Selected updates | Constraint validity | Conflict rate |
|---|---|---|---|---|
| Compatibility-blind (all candidates) | 88 | 1997 | 0.925 | 0.523 |
| Compatibility-aware (conflicts excluded) | 88 | 1927 | 1.000 | 0.000 |
| Strict (constraint-consistent only) | 88 | 1927 | 1.000 | 0.000 |

Conflict label vs ground truth: precision 1.000, recall 1.000 (tp 5, fp 0, fn 0).

## Normalization and deduplication

- Normalization: precision 1.000, recall 1.000 (69/69 expected, 69 found), severity agreement 1.000
- Deduplication: precision 1.000 (16/16 merged groups correct, 0 false merges), duplicate recall 1.000
