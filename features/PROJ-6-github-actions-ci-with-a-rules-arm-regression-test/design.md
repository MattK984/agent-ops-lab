# PROJ-6 Design: GitHub Actions CI with a rules-arm regression test

**Spec:** [spec.md](spec.md)

Adds a staged CI workflow, a note next to it, two offline tests and short doc edits. No code in
`src/` changes; nothing runs differently for the agent.

## A) Component structure

```
ci/
├── ci.yml                      NEW  staged GitHub Actions workflow "CI" (moved to .github/workflows/ by the maintainer)
│   ├── lint                    ruff check + ruff format --check
│   ├── typecheck               mypy
│   ├── test                    offline pytest (Postgres tests skip, as on a laptop)
│   ├── test-postgres           pgvector service, schema + all migrations, full pytest, fails on any skip
│   └── shell                   ops/tests/test_run_job.sh from the repo root
└── README.md                   NEW  why the file lives here + the two activation commands

agents/cve_triage/tests/
├── test_ci_workflow.py         NEW  guards the workflow file (job ids, SHA pins, read-only token, no secrets, image = compose.yaml)
└── test_evals_rules_regression.py  NEW  rule priority recomputed for 22 frozen cases; v1 rules-arm numbers pinned

README.md                       badge under the title, CI sentence in Development, "Does it still work?" row
docs/stack.md                   one sentence: CI runs Postgres + shell suites; one on the regression test
docs/cve-triage/evals.md        one paragraph: rules arm pinned in CI, what to do when rules change on purpose
```

## B) Data model

None. The regression test reads only the committed `frozen.jsonl` and `cases.yaml`. The CI Postgres
database is a throwaway service container with fixed, CI-only credentials.

## C) Tech decisions

- **Workflow staged under `ci/`:** the factory token has no `workflow` scope. All paths are relative
  to the repo root so `git mv` is the only change at activation.
- **Guard test finds the file either way:** prefers `.github/workflows/ci.yml`, falls back to
  `ci/ci.yml`, so the test keeps passing after the move. The `on` key (parsed as `True` by YAML) is
  ignored. The Postgres image is compared against the string read from `compose.yaml`.
- **Migrations by glob loop in sorted order with `set -euo pipefail` and `ON_ERROR_STOP=1`:** a future
  migration is picked up without editing the workflow, and a failure in the middle fails the step.
- **"No skip" enforced via JUnit XML:** pytest writes a report; a small inline Python step (standard
  library only) fails the job if `skipped > 0` or `tests == 0`. Green never means "nothing tested".
- **Rule priority recomputed as `assess.py` does it:** CVSS score, KEV = `kev_added` is set, host zone,
  host criticality, taken from the frozen inputs. Failure messages name the case ids and the
  follow-up steps from the spec.
- **Rules-arm numbers via the public functions** `run.rules_target` and `metrics.summary_scores`,
  outputs paired with labels by `case_id`. Missed P1s are pinned by id, computed with the same
  per-case metric (`metrics.case_scores`).

## D) Dependencies

None new. PyYAML is already a dependency. Actions: `actions/checkout` and `astral-sh/setup-uv`,
pinned to the SHAs from the spec.

## E) Backend needed?

No. CI configuration and tests only.

## Decision Log

| Decision | Alternative | Trade-off |
|---|---|---|
| JUnit XML check for skips | `pytest -rs` output grep | XML counts are exact; grepping text is brittle |
| Inline Python to read the XML | extra action / tool | no new action to pin; Python is on the runner |
| Psql loop over `db/migrations/*.sql` | list files explicitly | new migrations need no workflow edit (spec story 8) |
