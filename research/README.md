# Research harness

Answers the PRD's three research questions with the baselines and ablations it asks for. It reads **exports**, so it
runs identically on a controlled fixture and on real scans.

| RQ | Question | Compared | Metrics |
|---|---|---|---|
| RQ1 | Does context-aware prioritization order findings better than CVSS-only? | A: CVSS only. B: CVSS + EPSS + KEV. Proposed. Ablations without context and without EPSS/KEV | Risk Coverage@K, K needed for 80% |
| RQ2 | Does bundling cover more weighted risk per effort than fixing findings one by one? | CP-SAT, greedy, finding-by-finding. Ablations: no bundling, CVSS-only risk, no context, no EPSS/KEV | Reference weight covered, per effort unit, updates and budget needed for 80% |
| RQ3 | Does compatibility-aware selection reduce invalid or conflicting updates? | Compatibility-blind, aware (conflicts excluded), strict (consistent only) | Constraint validity, conflict rate, conflict-label precision/recall |
| - | Pipeline quality | labelled expected findings and duplicate groups | Normalization precision/recall, severity agreement, dedup precision, false merges |

## Run it

```bash
# 1. scan a repository in the app, then download the JSON export (scan page -> Export -> JSON)
# 2. write labels.json (format in the docstring of evaluate.py: your ground-truth weights per finding display id,
#    updates you know to be incompatible, expected findings, duplicate groups)
python research/evaluate.py --export scan.json --labels labels.json --name my-repo --budgets 4 8 12 20
# outputs research/results/my-repo.json and .md
```
Use the **same** commit SHA, scanner versions and feed snapshot for every compared method (they are recorded in the export).

## What the controlled fixture is and is not

`controlled/make_fixture.py` invents a 40-package npm project (seeded, deterministic) with known duplicates, known
incompatible updates, and exploitation labels that the simulated EPSS/KEV feeds follow only imperfectly. It runs through
the **real** pipeline, then the harness scores it against the known answers.

* **It is good for:** proving normalization, dedup, compatibility labelling and the export format are right (all
  measured at 1.000 on this fixture), and exercising the harness.
* **It is not evidence** for RQ1/RQ2 on real software. Those numbers depend on how the fixture's labels were drawn.
  Real answers need the PRD's 12-20 public repositories, scanned at pinned commits, with a reference ranking you label
  by hand. That part has not been done and cannot be done without real scans.

Read the RQ2 table with this in mind: the optimizer maximizes RepoSentry's own risk points (`obj`), so it can be
expected to win there. On the independent reference weights (`ref`) it wins only if the scores agree with the labels,
and the fixture shows cases where greedy covers more `ref` while the optimizer covers more `obj`.

`results/controlled-synthetic-fixture.{md,json}` is the output of the last run.
